"""Authenticated, raw-free persistence authority for privileged source redaction."""

from __future__ import annotations

import hashlib
import hmac
import json
from array import array
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, cast

from pydantic import ValidationError

from bundleInspector.core.source_limits import (
    SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX,
)
from bundleInspector.parser.js_string_codec import (
    MAX_JS_LITERAL_SOURCE_CHARACTERS,
    decode_js_string_literal,
    decode_js_template_element,
)
from bundleInspector.reporter.redaction import (
    _REDACTION_PROFILE_FIELD,
    _REDACTION_PROFILE_VERSION,
    REDACTED,
    SecretPatternBudgetExceeded,
    _mark_authenticated_report_redaction_provenance,
    _SecretReplacementIndex,
    _snapshot_source_redaction_authority,
    build_semantic_secret_candidates,
    build_semantic_secret_index,
    sanitize_report_copy,
    semantic_secret_variants,
)
from bundleInspector.reporter.redaction import (
    _finding_has_canonical_mask_state as _has_sealed_finding_mask_state,
)
from bundleInspector.storage.models import (
    Category,
    Finding,
    FindingSourceProtectionInterval,
    JSAsset,
    Report,
    SourceProtectedInterval,
    SourceRedactionAuthority,
    SourceRedactionAuthorityV2,
    SourceRedactionRecipe,
    SourceRedactionRecipeSegment,
    SourceSecretWitness,
)
from bundleInspector.storage.normalized_source import (
    MAX_NORMALIZED_SOURCE_LINES,
    NormalizedSourceLineIndexError,
    normalized_utf8_line_starts,
)
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceUnavailable

if TYPE_CHECKING:
    from bundleInspector.reporter.journal_input import CapturedJournalReport
    from bundleInspector.reporter.redaction import (
        _FinalizedSpooledReport,
        _OwnedStorageSnapshot,
        _SpooledSanitizedReport,
    )
    from bundleInspector.storage.report_record_spool import ReportRecordSpool

__all__ = [
    "MAX_SOURCE_AUTHORITY_SCAN_BYTES",
    "MAX_SOURCE_AUTHORITY_MATCH_WORK",
    "decode_report_with_source_redaction_authority",
    "prepare_sanitized_source_redaction_authority",
    "recover_source_redaction_context",
    "recover_source_redaction_index",
    "RecoveredSourceRedactionContext",
    "source_redaction_authority_structure",
    "validate_source_redaction_authority",
]

MAX_SOURCE_AUTHORITY_SCAN_BYTES = SOURCE_AUTHORITY_AGGREGATE_SCAN_BYTES_MAX
MAX_SOURCE_AUTHORITY_MATCH_WORK = 262_144
_MAX_SOURCE_AUTHORITY_SUBJECTS = 4096
_MAX_SOURCE_AUTHORITY_FINDINGS = 4096
_MAX_SOURCE_AUTHORITY_ASSETS = 4096
_MAX_SOURCE_AUTHORITY_LINES = MAX_NORMALIZED_SOURCE_LINES
_MAX_SOURCE_AUTHORITY_SUBJECT_SCALARS = 1024 * 1024
_MAX_SOURCE_AUTHORITY_SUBJECT_BYTES = 1024 * 1024
_MAX_SOURCE_AUTHORITY_SUBJECT_CANONICAL_BYTES = 4 * 1024 * 1024
_MAX_SOURCE_AUTHORITY_ASSET_CANONICAL_BYTES = 8 * 1024 * 1024
_MAX_SOURCE_AUTHORITY_AUTHENTICATION_BYTES = 4 * 1024 * 1024
_MAX_SOURCE_AUTHORITY_PROVENANCE_RECORDS = 16_384
_MAX_SOURCE_AUTHORITY_PROVENANCE_SCALARS = 1024 * 1024
_MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES = 1024 * 1024

_KEY_BYTES = 32
_AUTHORITY_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.auth-key.v1\0"
_AUTHORITY_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.auth.v1\0"
_WITNESS_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.witness-key.v1\0"
_WITNESS_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.witness.v1\0"
_SUBJECT_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.subject-key.v1\0"
_SUBJECT_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.subject.v1\0"
_ASSET_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.asset-key.v1\0"
_ASSET_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.asset.v1\0"
_V2_AUTHORITY_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.auth-key.v2\0"
_V2_AUTHORITY_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.auth.v2\0"
_V2_PATTERN_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.pattern-key.v2\0"
_V2_PATTERN_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.pattern.v2\0"
_V2_RECIPE_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.recipe-key.v2\0"
_V2_RECIPE_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.recipe.v2\0"
_V2_SUBJECT_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.subject-key.v2\0"
_V2_SUBJECT_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.subject.v2\0"
_V2_ASSET_KEY_DOMAIN = b"bundleinspector.source-redaction-authority.asset-key.v2\0"
_V2_ASSET_MESSAGE_DOMAIN = b"bundleinspector.source-redaction-authority.asset.v2\0"
_V2_DECODE_PROFILE = "js-cooked-provenance/v1"
_MAX_V2_RECIPE_SEGMENTS = 16_384
_MAX_V2_RECIPE_SOURCE_BYTES = 8 * 1024 * 1024
_MAX_V2_RECIPE_DECODE_SCALARS = 4 * 1024 * 1024
_MAX_V2_PROTECTED_INTERVALS = 16_384
_MAX_V2_PROTECTED_SOURCE_BYTES = 8 * 1024 * 1024
_LOWER_HEX = frozenset("0123456789abcdef")

SourceContentReader = Callable[[str, int], Awaitable[bytes | None]]


@dataclass(frozen=True, slots=True)
class _AssetFacts:
    original_to_normalized: Mapping[str, str]
    normalized_sizes: Mapping[str, int]
    normalized_content: Mapping[str, bytes]
    evidence_targets: Mapping[tuple[str, str], tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class _CommittedAuthorityInputs:
    """Bounded proof inputs, without retaining projected asset/finding models."""

    id: str
    job_id: str
    asset_count: int
    secret_count: int
    subject_material: bytes = field(repr=False)
    asset_material: bytes = field(repr=False)
    facts: _AssetFacts
    secret_finding_ids: tuple[str, ...] = ()
    protected_targets: tuple[tuple[str, int, int], ...] = ()


@dataclass(frozen=True, slots=True)
class _Pattern:
    value: bytes
    owners: frozenset[int]
    exact_owners: frozenset[int]


_ProofMode = Literal["literal", "source_assignment"]
_ColumnConvention = Literal["codepoint", "utf16"]


@dataclass(frozen=True, slots=True)
class _ColumnPosition:
    byte_offset: int
    codepoint_column: int
    utf16_column: int
    conventions: frozenset[_ColumnConvention]


@dataclass(frozen=True, slots=True)
class _EvidenceLine:
    byte_start: int
    byte_end: int
    text: str


@dataclass(frozen=True, slots=True)
class _PreparedWitness:
    content_hash: str
    content_size: int
    byte_start: int
    byte_end: int
    raw: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class _PreparedRecipeSegment:
    value_start: int
    value_end: int
    byte_start: int
    byte_end: int
    decode_mode: Literal[
        "utf8_identity_v1",
        "js_string_escape_v1",
        "js_template_escape_v1",
    ]


@dataclass(frozen=True, slots=True)
class _CodepointRecipeSegment:
    value_start: int
    value_end: int
    source_start: int
    source_end: int
    kind: Literal["identity", "escape"]
    mode: Literal["string", "template"]


@dataclass(frozen=True, slots=True)
class _DecodedProvenance:
    value_start: int
    value_end: int
    file_hash: str
    segments: tuple[_CodepointRecipeSegment, ...]


@dataclass(frozen=True, slots=True)
class _PreparedRecipe:
    finding_id: str
    content_hash: str
    content_size: int
    segments: tuple[_PreparedRecipeSegment, ...]
    raw: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class _PreparedProtectedInterval:
    content_hash: str
    content_size: int
    byte_start: int
    byte_end: int


@dataclass(frozen=True, slots=True)
class PreparedSourceRedactionAuthority:
    report_id: str
    job_id: str
    subject_material: bytes = field(repr=False)
    asset_material: bytes = field(repr=False)
    asset_sizes: tuple[tuple[str, int], ...]
    secret_count: int
    reuse_existing: bool
    existing_authority: SourceRedactionAuthority | None = field(
        default=None,
        repr=False,
    )
    witnesses: tuple[_PreparedWitness, ...] = ()
    raw_pattern_count: int = 0
    raw_pattern_bytes: int = 0
    expanded_pattern_count: int = 0
    expanded_pattern_bytes: int = 0


@dataclass(frozen=True, slots=True)
class _PreparedSourceRedactionAuthorityV2:
    report_id: str
    job_id: str
    subject_material: bytes = field(repr=False)
    asset_material: bytes = field(repr=False)
    asset_sizes: tuple[tuple[str, int], ...]
    secret_count: int
    secret_finding_ids: tuple[str, ...]
    reuse_existing: bool
    existing_authority: SourceRedactionAuthorityV2 | None = field(
        default=None,
        repr=False,
    )
    recipes: tuple[_PreparedRecipe, ...] = ()
    protected_intervals: tuple[_PreparedProtectedInterval, ...] = ()
    raw_pattern_count: int = 0
    raw_pattern_bytes: int = 0
    expanded_pattern_count: int = 0
    expanded_pattern_bytes: int = 0


@dataclass(frozen=True, slots=True)
class RecoveredSourceRedactionContext:
    """Request-local semantic matcher and authenticated normalized-source intervals."""

    replacements: _SecretReplacementIndex
    protected_intervals_by_content_hash: Mapping[
        str,
        tuple[tuple[int, int], ...],
    ]


def source_redaction_authority_structure(
    value: object,
) -> dict[str, object] | None:
    """Return a canonical raw- and authentication-free authority projection."""

    if type(value) is PreparedSourceRedactionAuthority:
        prepared_v1 = cast(PreparedSourceRedactionAuthority, value)
        if prepared_v1.reuse_existing:
            if type(prepared_v1.existing_authority) is not SourceRedactionAuthority:
                return None
            return source_redaction_authority_structure(
                prepared_v1.existing_authority,
            )
        if prepared_v1.existing_authority is not None or any(
            type(witness) is not _PreparedWitness for witness in prepared_v1.witnesses
        ):
            return None
        report_id = prepared_v1.report_id
        job_id = prepared_v1.job_id
        raw_pattern_count = prepared_v1.raw_pattern_count
        raw_pattern_bytes = prepared_v1.raw_pattern_bytes
        expanded_pattern_count = prepared_v1.expanded_pattern_count
        expanded_pattern_bytes = prepared_v1.expanded_pattern_bytes
        witness_records = [
            {
                "content_hash": witness.content_hash,
                "content_size": witness.content_size,
                "byte_start": witness.byte_start,
                "byte_end": witness.byte_end,
            }
            for witness in prepared_v1.witnesses
        ]
    elif type(value) is SourceRedactionAuthority:
        authority_v1 = cast(SourceRedactionAuthority, value)
        if any(type(witness) is not SourceSecretWitness for witness in authority_v1.witnesses):
            return None
        report_id = authority_v1.report_id
        job_id = authority_v1.job_id
        raw_pattern_count = authority_v1.raw_pattern_count
        raw_pattern_bytes = authority_v1.raw_pattern_bytes
        expanded_pattern_count = authority_v1.expanded_pattern_count
        expanded_pattern_bytes = authority_v1.expanded_pattern_bytes
        witness_records = [
            {
                "content_hash": witness.content_hash,
                "content_size": witness.content_size,
                "byte_start": witness.byte_start,
                "byte_end": witness.byte_end,
            }
            for witness in authority_v1.witnesses
        ]
    else:
        witness_records = []
        report_id = ""
        job_id = ""
        raw_pattern_count = 0
        raw_pattern_bytes = 0
        expanded_pattern_count = 0
        expanded_pattern_bytes = 0
    if type(value) in {PreparedSourceRedactionAuthority, SourceRedactionAuthority}:
        witness_records.sort(
            key=lambda witness: (
                witness["content_hash"],
                witness["content_size"],
                witness["byte_start"],
                witness["byte_end"],
            )
        )
        return {
            "version": 1,
            "coordinate_space": "normalized_utf8",
            "report_id": report_id,
            "job_id": job_id,
            "raw_pattern_count": raw_pattern_count,
            "raw_pattern_bytes": raw_pattern_bytes,
            "expanded_pattern_count": expanded_pattern_count,
            "expanded_pattern_bytes": expanded_pattern_bytes,
            "witnesses": witness_records,
        }

    if type(value) is _PreparedSourceRedactionAuthorityV2:
        prepared_v2 = cast(_PreparedSourceRedactionAuthorityV2, value)
        if prepared_v2.reuse_existing:
            if type(prepared_v2.existing_authority) is not SourceRedactionAuthorityV2:
                return None
            return source_redaction_authority_structure(
                prepared_v2.existing_authority,
            )
        if (
            prepared_v2.existing_authority is not None
            or any(type(recipe) is not _PreparedRecipe for recipe in prepared_v2.recipes)
            or any(
                type(segment) is not _PreparedRecipeSegment
                for recipe in prepared_v2.recipes
                for segment in recipe.segments
            )
            or any(
                type(interval) is not _PreparedProtectedInterval
                for interval in prepared_v2.protected_intervals
            )
        ):
            return None
        v2_report_id = prepared_v2.report_id
        v2_job_id = prepared_v2.job_id
        v2_raw_pattern_count = prepared_v2.raw_pattern_count
        v2_raw_pattern_bytes = prepared_v2.raw_pattern_bytes
        v2_expanded_pattern_count = prepared_v2.expanded_pattern_count
        v2_expanded_pattern_bytes = prepared_v2.expanded_pattern_bytes
        prepared_recipes: Sequence[_PreparedRecipe | SourceRedactionRecipe] = prepared_v2.recipes
        prepared_intervals: Sequence[_PreparedProtectedInterval | SourceProtectedInterval] = (
            prepared_v2.protected_intervals
        )
    elif type(value) is SourceRedactionAuthorityV2:
        authority_v2 = cast(SourceRedactionAuthorityV2, value)
        if (
            any(type(recipe) is not SourceRedactionRecipe for recipe in authority_v2.recipes)
            or any(
                type(segment) is not SourceRedactionRecipeSegment
                for recipe in authority_v2.recipes
                for segment in recipe.segments
            )
            or any(
                type(interval) is not SourceProtectedInterval
                for interval in authority_v2.protected_intervals
            )
        ):
            return None
        v2_report_id = authority_v2.report_id
        v2_job_id = authority_v2.job_id
        v2_raw_pattern_count = authority_v2.raw_pattern_count
        v2_raw_pattern_bytes = authority_v2.raw_pattern_bytes
        v2_expanded_pattern_count = authority_v2.expanded_pattern_count
        v2_expanded_pattern_bytes = authority_v2.expanded_pattern_bytes
        prepared_recipes = authority_v2.recipes
        prepared_intervals = authority_v2.protected_intervals
    else:
        return None

    recipe_records = [
        {
            "finding_id": recipe.finding_id,
            "content_hash": recipe.content_hash,
            "content_size": recipe.content_size,
            "segments": [_v2_segment_record(segment) for segment in recipe.segments],
        }
        for recipe in prepared_recipes
    ]
    recipe_records.sort(
        key=lambda recipe: (
            recipe["finding_id"],
            recipe["content_hash"],
            recipe["content_size"],
            _canonical_json(recipe["segments"]),
        )
    )
    structure: dict[str, object] = {
        "version": 2,
        "coordinate_space": "normalized_utf8",
        "decode_profile": _V2_DECODE_PROFILE,
        "report_id": v2_report_id,
        "job_id": v2_job_id,
        "raw_pattern_count": v2_raw_pattern_count,
        "raw_pattern_bytes": v2_raw_pattern_bytes,
        "expanded_pattern_count": v2_expanded_pattern_count,
        "expanded_pattern_bytes": v2_expanded_pattern_bytes,
        "recipes": recipe_records,
    }
    if prepared_intervals:
        structure["protected_intervals"] = [
            {
                "content_hash": interval.content_hash,
                "content_size": interval.content_size,
                "byte_start": interval.byte_start,
                "byte_end": interval.byte_end,
            }
            for interval in prepared_intervals
        ]
    return structure


class _BytePatternScanner:
    """Bounded byte Aho-Corasick scanner returning coverage and first exact witnesses."""

    def __init__(self, patterns: Sequence[_Pattern]) -> None:
        self._patterns = tuple(patterns)
        transitions: list[dict[int, int]] = [{}]
        failures = [0]
        outputs: list[list[int]] = [[]]
        for pattern_index, pattern in enumerate(self._patterns):
            state = 0
            for byte in pattern.value:
                child = transitions[state].get(byte)
                if child is None:
                    child = len(transitions)
                    transitions[state][byte] = child
                    transitions.append({})
                    failures.append(0)
                    outputs.append([])
                state = child
            outputs[state].append(pattern_index)

        pending: deque[int] = deque()
        for child in transitions[0].values():
            pending.append(child)
        while pending:
            state = pending.popleft()
            for byte, child in transitions[state].items():
                pending.append(child)
                fallback = failures[state]
                while fallback and byte not in transitions[fallback]:
                    fallback = failures[fallback]
                failures[child] = transitions[fallback].get(byte, 0)
                outputs[child].extend(outputs[failures[child]])

        self._transitions = tuple(transitions)
        self._failures = tuple(failures)
        self._outputs = tuple(tuple(sorted(set(items))) for items in outputs)

    def scan(
        self,
        content: bytes,
        *,
        max_work: int,
    ) -> tuple[dict[int, tuple[int, int]], int] | None:
        witnesses: dict[int, tuple[int, int]] = {}
        work = 0
        state = 0
        for end, byte in enumerate(content, start=1):
            while state and byte not in self._transitions[state]:
                state = self._failures[state]
            state = self._transitions[state].get(byte, 0)
            for pattern_index in self._outputs[state]:
                pattern = self._patterns[pattern_index]
                addition = 1 + len(pattern.owners) + len(pattern.exact_owners)
                if addition > max_work - work:
                    return None
                work += addition
                start = end - len(pattern.value)
                for owner in pattern.exact_owners:
                    witnesses.setdefault(owner, (start, end))
        return witnesses, work


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def _derived_key(master_key: bytes, domain: bytes) -> bytes:
    if not isinstance(master_key, bytes) or len(master_key) != _KEY_BYTES:
        raise ValueError("source-redaction authority key is invalid")
    return hmac.new(master_key, domain, hashlib.sha256).digest()


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in _LOWER_HEX for character in value)
    )


def _strict_non_negative_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _decoded_provenance(
    finding: Finding,
) -> tuple[bool, _DecodedProvenance | None]:
    """Parse the detector-owned recipe projection without accepting loose metadata."""

    metadata = finding.metadata
    if "decoded_source_provenance" not in metadata:
        return False, None
    raw = metadata.get("decoded_source_provenance")
    if (
        type(raw) is not dict
        or set(raw)
        != {
            "version",
            "coordinate_space",
            "file_hash",
            "value_start",
            "value_end",
            "source_spans",
        }
        or type(raw.get("version")) is not int
        or raw.get("version") != 1
        or raw.get("coordinate_space") != "unicode_code_point"
        or not isinstance(raw.get("file_hash"), str)
    ):
        return True, None
    value_start = _strict_non_negative_int(raw.get("value_start"))
    value_end = _strict_non_negative_int(raw.get("value_end"))
    resolved_start = _strict_non_negative_int(metadata.get("resolved_match_start"))
    resolved_end = _strict_non_negative_int(metadata.get("resolved_match_end"))
    source_spans = raw.get("source_spans")
    if type(source_spans) not in (list, tuple):
        return True, None
    source_span_values = cast(list[Any] | tuple[Any, ...], source_spans)
    if (
        value_start is None
        or value_end is None
        or value_end <= value_start
        or resolved_start != value_start
        or resolved_end != value_end
        or not 1 <= len(source_span_values) <= _MAX_V2_RECIPE_SEGMENTS
    ):
        return True, None
    cursor = value_start
    parsed: list[_CodepointRecipeSegment] = []
    for candidate in source_span_values:
        if type(candidate) is not dict or set(candidate) != {
            "value_start",
            "value_end",
            "source_start",
            "source_end",
            "kind",
            "mode",
        }:
            return True, None
        span_value_start = _strict_non_negative_int(candidate.get("value_start"))
        span_value_end = _strict_non_negative_int(candidate.get("value_end"))
        source_start = _strict_non_negative_int(candidate.get("source_start"))
        source_end = _strict_non_negative_int(candidate.get("source_end"))
        kind = candidate.get("kind")
        mode = candidate.get("mode")
        if (
            span_value_start is None
            or span_value_end is None
            or source_start is None
            or source_end is None
            or span_value_start != cursor
            or span_value_end <= span_value_start
            or source_end <= source_start
            or kind not in {"identity", "escape"}
            or mode not in {"string", "template"}
        ):
            return True, None
        parsed.append(
            _CodepointRecipeSegment(
                value_start=span_value_start,
                value_end=span_value_end,
                source_start=source_start,
                source_end=source_end,
                kind=cast(Literal["identity", "escape"], kind),
                mode=cast(Literal["string", "template"], mode),
            )
        )
        cursor = span_value_end
    if cursor != value_end:
        return True, None
    return True, _DecodedProvenance(
        value_start=value_start,
        value_end=value_end,
        file_hash=cast(str, raw["file_hash"]),
        segments=tuple(parsed),
    )


def _v2_subject_provenance_record(
    finding: Finding,
) -> dict[str, object] | None:
    present, provenance = _decoded_provenance(finding)
    source_start = finding.metadata.get("source_start")
    source_end = finding.metadata.get("source_end")
    if present and provenance is None:
        return None
    if (source_start is None) != (source_end is None):
        return None
    if source_start is not None:
        source_start = _strict_non_negative_int(source_start)
        source_end = _strict_non_negative_int(source_end)
        if source_start is None or source_end is None or source_end <= source_start:
            return None
    if provenance is None:
        return {
            "present": False,
            "source_start": source_start,
            "source_end": source_end,
        }
    return {
        "present": True,
        "version": 1,
        "coordinate_space": "unicode_code_point",
        "file_hash": provenance.file_hash,
        "value_start": provenance.value_start,
        "value_end": provenance.value_end,
        "source_start": source_start,
        "source_end": source_end,
        "source_spans": [
            {
                "value_start": span.value_start,
                "value_end": span.value_end,
                "source_start": span.source_start,
                "source_end": span.source_end,
                "kind": span.kind,
                "mode": span.mode,
            }
            for span in provenance.segments
        ],
    }


def _secret_findings(report: Report) -> tuple[Finding, ...] | None:
    if len(report.findings) > _MAX_SOURCE_AUTHORITY_FINDINGS:
        return None
    secrets: list[Finding] = []
    for finding in report.findings:
        if finding.category is not Category.SECRET:
            continue
        if len(secrets) >= _MAX_SOURCE_AUTHORITY_SUBJECTS:
            return None
        secrets.append(finding)
    return tuple(secrets)


def _source_protection_handoffs(
    report: Report,
) -> tuple[tuple[Finding, FindingSourceProtectionInterval], ...] | None:
    if len(report.findings) > _MAX_SOURCE_AUTHORITY_FINDINGS:
        return None
    admitted: list[tuple[Finding, FindingSourceProtectionInterval]] = []
    for finding in report.findings:
        intervals = finding.source_protection_intervals
        if type(intervals) is not tuple:
            return None
        for interval in tuple.__iter__(intervals):
            if (
                type(interval) is not FindingSourceProtectionInterval
                or len(admitted) >= _MAX_V2_PROTECTED_INTERVALS
                or not hmac.compare_digest(interval.file_hash, finding.evidence.file_hash)
                or interval.codepoint_end > MAX_SOURCE_AUTHORITY_SCAN_BYTES
            ):
                return None
            admitted.append((finding, interval))
    return tuple(admitted)


def _report_declares_source_protection(report: Report) -> bool:
    for finding in report.findings:
        intervals = finding.source_protection_intervals
        if type(intervals) is not tuple or bool(intervals):
            return True
    return False


def _finding_has_canonical_mask_state(finding: Finding) -> bool:
    return _has_sealed_finding_mask_state(finding)


class _SubjectWorkBudget:
    """Admit subject metadata without retaining its source findings."""

    def __init__(self, report_id: str, job_id: str) -> None:
        self.scalar_total = 0
        self.byte_total = 0
        self.valid = self._values((report_id, job_id))

    def _values(self, values: Sequence[str | None]) -> bool:
        try:
            for value in values:
                if value is None:
                    continue
                if not isinstance(value, str):
                    return False
                scalar_size = len(value)
                if scalar_size > _MAX_SOURCE_AUTHORITY_SUBJECT_SCALARS - self.scalar_total:
                    return False
                self.scalar_total += scalar_size
                encoded_size = len(value.encode("utf-8"))
                if encoded_size > _MAX_SOURCE_AUTHORITY_SUBJECT_BYTES - self.byte_total:
                    return False
                self.byte_total += encoded_size
        except UnicodeEncodeError:
            return False
        return True

    def admit(self, finding: Finding) -> bool:
        if not self.valid:
            return False
        evidence = finding.evidence
        self.valid = self._values((
            finding.id, finding.rule_id, finding.value_type, evidence.file_url,
            evidence.file_hash, evidence.original_file_url,
        ))
        if not self.valid:
            return False
        if not isinstance(finding.extracted_value, str) or len(finding.extracted_value) > 65_536:
            self.valid = False
            return False
        for coordinate, minimum, maximum in (
            (evidence.original_line, 0, _MAX_SOURCE_AUTHORITY_LINES),
            (evidence.original_column, 0, MAX_SOURCE_AUTHORITY_SCAN_BYTES),
        ):
            if coordinate is not None and (
                isinstance(coordinate, bool)
                or not isinstance(coordinate, int)
                or not minimum <= coordinate <= maximum
            ):
                self.valid = False
                return False
        return True


def _subject_work_is_admitted(
    report: Report,
    secrets: Sequence[Finding],
) -> bool:
    budget = _SubjectWorkBudget(report.id, report.job_id)
    return budget.valid and all(budget.admit(finding) for finding in secrets)


def _proof_mode(finding: Finding) -> _ProofMode | None:
    metadata = finding.metadata
    for name in ("virtual_source", "static_composed", "source_assignment_match"):
        if name in metadata and not isinstance(metadata[name], bool):
            return None
    if ("decoded_payload" in metadata or metadata.get("virtual_source") is True
            or metadata.get("static_composed") is True):
        return None
    if metadata.get("source_assignment_match") is True:
        return "source_assignment"
    if "static_composed" in metadata and metadata["static_composed"] is False:
        return "literal"
    return None


def _proof_premises(
    finding: Finding,
    *,
    raw_scalar_length: int | None,
) -> _ProofMode | None:
    mode = _proof_mode(finding)
    metadata = finding.metadata
    resolved_start = metadata.get("resolved_match_start")
    resolved_end = metadata.get("resolved_match_end")
    line = finding.evidence.line
    column = finding.evidence.column
    end_line = finding.evidence.end_line
    end_column = finding.evidence.end_column
    if (
        mode is None
        or isinstance(line, bool)
        or not isinstance(line, int)
        or not 1 <= line <= _MAX_SOURCE_AUTHORITY_LINES
        or isinstance(column, bool)
        or not isinstance(column, int)
        or not 0 <= column <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
        or isinstance(resolved_start, bool)
        or not isinstance(resolved_start, int)
        or isinstance(resolved_end, bool)
        or not isinstance(resolved_end, int)
        or not 0 <= resolved_start <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
        or not 0 < resolved_end <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
        or resolved_end <= resolved_start
        or (raw_scalar_length is not None and resolved_end - resolved_start != raw_scalar_length)
        or (end_line is None) != (end_column is None)
        or (
            end_line is not None
            and (
                isinstance(end_line, bool)
                or not isinstance(end_line, int)
                or not 1 <= end_line <= _MAX_SOURCE_AUTHORITY_LINES
                or isinstance(end_column, bool)
                or not isinstance(end_column, int)
                or not 0 <= end_column <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
            )
        )
    ):
        return None
    return mode


def _metadata_bool_record(finding: Finding, name: str) -> dict[str, object]:
    value = finding.metadata.get(name)
    return {
        "present": name in finding.metadata,
        "value": value if isinstance(value, bool) else None,
    }


def _subject_record_entry(
    finding: Finding,
    *,
    use_v2: bool,
) -> tuple[bytes, dict[str, object]] | None:
    provenance = None
    if use_v2:
        for name in ("virtual_source", "static_composed", "source_assignment_match"):
            if name in finding.metadata and not isinstance(finding.metadata[name], bool):
                return None
        provenance = _v2_subject_provenance_record(finding)
        if provenance is None:
            return None
    evidence = finding.evidence
    record: dict[str, object] = {
        "finding_id": finding.id,
        "rule_id": finding.rule_id,
        "value_type": finding.value_type,
        "file_url": evidence.file_url,
        "file_hash": evidence.file_hash,
        "line": evidence.line,
        "column": evidence.column,
        "end_line": evidence.end_line,
        "end_column": evidence.end_column,
        "original_file_url": evidence.original_file_url,
        "original_line": evidence.original_line,
        "original_column": evidence.original_column,
    }
    if not use_v2:
        record["proof_mode"] = _proof_mode(finding) or "invalid"
    record.update({
        "virtual_source": _metadata_bool_record(finding, "virtual_source"),
        "static_composed": _metadata_bool_record(finding, "static_composed"),
        "source_assignment_match": _metadata_bool_record(finding, "source_assignment_match"),
        "resolved_match_start_present": "resolved_match_start" in finding.metadata,
        "resolved_match_start": finding.metadata.get("resolved_match_start"),
        "resolved_match_end_present": "resolved_match_end" in finding.metadata,
        "resolved_match_end": finding.metadata.get("resolved_match_end"),
    })
    if use_v2:
        record["decoded_source_provenance"] = provenance
    try:
        return _canonical_json(record), record
    except (TypeError, UnicodeError, ValueError):
        return None


def _subject_record_bytes(finding: Finding, *, use_v2: bool) -> bytes | None:
    entry = _subject_record_entry(finding, use_v2=use_v2)
    return None if entry is None else entry[0]


def _asset_record_entry(asset: JSAsset) -> tuple[bytes, dict[str, object]] | None:
    record: dict[str, object] = {
        "asset_id": asset.id,
        "url": asset.url,
        "content_hash": asset.content_hash,
        "normalized_hash": asset.normalized_hash or asset.content_hash,
        "content_size": asset.size,
        "source": asset.source.value,
        "provenance": [
            {
                "url": item.url,
                "initiator": item.initiator,
                "load_context": item.load_context,
                "method": item.method.value,
            }
            for item in asset.provenance
        ],
    }
    try:
        return _canonical_json(record), record
    except (TypeError, UnicodeError, ValueError):
        return None


def _asset_record_bytes(asset: JSAsset) -> bytes | None:
    entry = _asset_record_entry(asset)
    return None if entry is None else entry[0]


def _canonical_record_envelope(
    report_id: str,
    job_id: str,
    kind: Literal["subjects", "assets"],
    *,
    use_v2: bool,
) -> dict[str, object]:
    envelope: dict[str, object] = {"report_id": report_id, "job_id": job_id, kind: []}
    if use_v2 and kind == "subjects":
        envelope["version"] = 2
    return envelope


def _canonical_record_material(
    report_id: str,
    job_id: str,
    kind: Literal["subjects", "assets"],
    encoded_records: Sequence[bytes],
    *,
    use_v2: bool = False,
) -> bytes | None:
    """Join trusted canonical rows with the existing byte-sorted JSON envelope."""
    if kind not in ("subjects", "assets"):
        return None
    envelope = _canonical_record_envelope(report_id, job_id, kind, use_v2=use_v2)
    limit = (
        _MAX_SOURCE_AUTHORITY_SUBJECT_CANONICAL_BYTES
        if kind == "subjects" else _MAX_SOURCE_AUTHORITY_ASSET_CANONICAL_BYTES
    )
    try:
        size = len(_canonical_json(envelope))
        ordered: list[bytes] = []
        for encoded in encoded_records:
            if type(encoded) is not bytes:
                return None
            addition = len(encoded) + bool(ordered)
            if addition > limit - size:
                return None
            size += addition
            ordered.append(encoded)
        if size > limit:
            return None
        ordered.sort()
        parts: list[bytes] = [b"{"]
        for ordinal, name in enumerate(sorted(envelope)):
            if ordinal:
                parts.append(b",")
            parts.extend((_canonical_json(name), b":"))
            if name == kind:
                parts.append(b"[")
                for record_ordinal, encoded in enumerate(ordered):
                    if record_ordinal:
                        parts.append(b",")
                    parts.append(encoded)
                parts.append(b"]")
            else:
                parts.append(_canonical_json(envelope[name]))
        parts.append(b"}")
        return b"".join(parts)
    except (TypeError, UnicodeError, ValueError):
        return None


def _subject_records(
    report: Report,
    secrets: Sequence[Finding] | None = None,
    *,
    admitted: bool = False,
) -> list[dict[str, object]] | None:
    if secrets is None:
        secrets = _secret_findings(report)
    if secrets is None or (not admitted and not _subject_work_is_admitted(report, secrets)):
        return None
    encoded_records: list[tuple[bytes, dict[str, object]]] = []
    empty_envelope_size = len(
        _canonical_json({"report_id": report.id, "job_id": report.job_id, "subjects": []})
    )
    records_size = 0
    for finding in secrets:
        entry = _subject_record_entry(finding, use_v2=False)
        if entry is None:
            return None
        encoded, record = entry
        candidate_size = (
            empty_envelope_size + records_size + len(encoded) + (1 if encoded_records else 0)
        )
        if candidate_size > _MAX_SOURCE_AUTHORITY_SUBJECT_CANONICAL_BYTES:
            return None
        records_size += len(encoded) + (1 if encoded_records else 0)
        encoded_records.append((encoded, record))
    encoded_records.sort(key=lambda item: item[0])
    return [record for _encoded, record in encoded_records]


def _asset_records(report: Report) -> list[dict[str, object]] | None:
    encoded_records: list[tuple[bytes, dict[str, object]]] = []
    empty_envelope_size = len(
        _canonical_json({"report_id": report.id, "job_id": report.job_id, "assets": []})
    )
    records_size = 0
    for asset in report.assets:
        entry = _asset_record_entry(asset)
        if entry is None:
            return None
        encoded, record = entry
        candidate_size = (
            empty_envelope_size + records_size + len(encoded) + (1 if encoded_records else 0)
        )
        if candidate_size > _MAX_SOURCE_AUTHORITY_ASSET_CANONICAL_BYTES:
            return None
        records_size += len(encoded) + (1 if encoded_records else 0)
        encoded_records.append((encoded, record))
    encoded_records.sort(key=lambda item: item[0])
    return [record for _encoded, record in encoded_records]


def _subject_material(
    report: Report,
    secrets: Sequence[Finding] | None = None,
    *,
    admitted: bool = False,
) -> bytes | None:
    return _subject_material_for_version(report, secrets, admitted=admitted, use_v2=False)


def _v2_subject_material(
    report: Report,
    secrets: Sequence[Finding] | None = None,
    *,
    admitted: bool = False,
) -> bytes | None:
    return _subject_material_for_version(report, secrets, admitted=admitted, use_v2=True)


def _subject_material_for_version(
    report: Report,
    secrets: Sequence[Finding] | None,
    *,
    admitted: bool,
    use_v2: bool,
) -> bytes | None:
    if secrets is None:
        secrets = _secret_findings(report)
    if secrets is None or (not admitted and not _subject_work_is_admitted(report, secrets)):
        return None
    encoded_records: list[bytes] = []
    empty_envelope_size = len(
        _canonical_json(_canonical_record_envelope(
            report.id, report.job_id, "subjects", use_v2=use_v2,
        ))
    )
    records_size = 0
    for finding in secrets:
        encoded_record = _subject_record_bytes(finding, use_v2=use_v2)
        if encoded_record is None:
            return None
        candidate_size = (
            empty_envelope_size + records_size + len(encoded_record) + (1 if encoded_records else 0)
        )
        if candidate_size > _MAX_SOURCE_AUTHORITY_SUBJECT_CANONICAL_BYTES:
            return None
        records_size += len(encoded_record) + (1 if encoded_records else 0)
        encoded_records.append(encoded_record)
    return _canonical_record_material(
        report.id, report.job_id, "subjects", encoded_records, use_v2=use_v2,
    )


def _subject_commitment_from_material(material: bytes, master_key: bytes) -> str:
    key = _derived_key(master_key, _SUBJECT_KEY_DOMAIN)
    return hmac.new(key, _SUBJECT_MESSAGE_DOMAIN + material, hashlib.sha256).hexdigest()


def _subject_commitment(report: Report, master_key: bytes) -> str | None:
    material = _subject_material(report)
    if material is None:
        return None
    return _subject_commitment_from_material(material, master_key)


def _asset_material(report: Report, *, admitted: bool = False) -> bytes | None:
    if not admitted and _asset_facts(report, require_content=False) is None:
        return None
    encoded_records: list[bytes] = []
    empty_envelope_size = len(_canonical_json(_canonical_record_envelope(
        report.id, report.job_id, "assets", use_v2=False,
    )))
    records_size = 0
    for asset in report.assets:
        encoded = _asset_record_bytes(asset)
        if encoded is None:
            return None
        addition = len(encoded) + bool(encoded_records)
        if addition > _MAX_SOURCE_AUTHORITY_ASSET_CANONICAL_BYTES - empty_envelope_size - records_size:
            return None
        records_size += addition
        encoded_records.append(encoded)
    return _canonical_record_material(report.id, report.job_id, "assets", encoded_records)


def _asset_commitment_from_material(material: bytes, master_key: bytes) -> str:
    key = _derived_key(master_key, _ASSET_KEY_DOMAIN)
    return hmac.new(key, _ASSET_MESSAGE_DOMAIN + material, hashlib.sha256).hexdigest()


def _asset_commitment(report: Report, master_key: bytes) -> str | None:
    material = _asset_material(report)
    if material is None:
        return None
    return _asset_commitment_from_material(material, master_key)


def _v2_framed_authentication(
    master_key: bytes,
    *,
    key_domain: bytes,
    message_domain: bytes,
    parts: Sequence[bytes],
) -> str:
    key = _derived_key(master_key, key_domain)
    digest = hmac.new(key, message_domain, hashlib.sha256)
    for part in parts:
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def _v2_subject_commitment_from_material(
    material: bytes,
    master_key: bytes,
) -> str:
    return _v2_framed_authentication(
        master_key,
        key_domain=_V2_SUBJECT_KEY_DOMAIN,
        message_domain=_V2_SUBJECT_MESSAGE_DOMAIN,
        parts=(material,),
    )


def _v2_asset_commitment_from_material(
    material: bytes,
    master_key: bytes,
) -> str:
    return _v2_framed_authentication(
        master_key,
        key_domain=_V2_ASSET_KEY_DOMAIN,
        message_domain=_V2_ASSET_MESSAGE_DOMAIN,
        parts=(material,),
    )


def _v2_pattern_authentication(
    master_key: bytes,
    *,
    report_id: str,
    job_id: str,
    raw: bytes,
) -> str:
    return _v2_framed_authentication(
        master_key,
        key_domain=_V2_PATTERN_KEY_DOMAIN,
        message_domain=_V2_PATTERN_MESSAGE_DOMAIN,
        parts=(
            report_id.encode("utf-8"),
            job_id.encode("utf-8"),
            _V2_DECODE_PROFILE.encode("ascii"),
            raw,
        ),
    )


def _v2_segment_record(
    segment: _PreparedRecipeSegment | SourceRedactionRecipeSegment,
) -> dict[str, object]:
    return {
        "value_start": segment.value_start,
        "value_end": segment.value_end,
        "byte_start": segment.byte_start,
        "byte_end": segment.byte_end,
        "decode_mode": segment.decode_mode,
    }


def _v2_recipe_authentication(
    master_key: bytes,
    *,
    report_id: str,
    job_id: str,
    finding_id: str,
    content_hash: str,
    content_size: int,
    segments: Sequence[_PreparedRecipeSegment | SourceRedactionRecipeSegment],
    pattern_authentication: str,
    raw: bytes,
) -> str:
    recipe_material = _canonical_json(
        {
            "version": 2,
            "decode_profile": _V2_DECODE_PROFILE,
            "report_id": report_id,
            "job_id": job_id,
            "finding_id": finding_id,
            "content_hash": content_hash,
            "content_size": content_size,
            "segments": [_v2_segment_record(segment) for segment in segments],
            "pattern_authentication": pattern_authentication,
        }
    )
    return _v2_framed_authentication(
        master_key,
        key_domain=_V2_RECIPE_KEY_DOMAIN,
        message_domain=_V2_RECIPE_MESSAGE_DOMAIN,
        parts=(recipe_material, raw),
    )


def _v2_authority_record(
    authority: SourceRedactionAuthorityV2,
) -> dict[str, object]:
    record = authority.model_dump(mode="json", exclude={"authentication"})
    # Authorities signed before protected intervals existed omitted this key. Keeping the empty
    # extension out of the authenticated record preserves their exact V2 authentication contract.
    if not authority.protected_intervals:
        record.pop("protected_intervals", None)
    return record


def _v2_authority_authentication(
    authority: SourceRedactionAuthorityV2,
    master_key: bytes,
) -> str | None:
    try:
        encoded = _canonical_json(_v2_authority_record(authority))
    except (TypeError, UnicodeError, ValueError):
        return None
    if len(encoded) > _MAX_SOURCE_AUTHORITY_AUTHENTICATION_BYTES:
        return None
    return _v2_framed_authentication(
        master_key,
        key_domain=_V2_AUTHORITY_KEY_DOMAIN,
        message_domain=_V2_AUTHORITY_MESSAGE_DOMAIN,
        parts=(encoded,),
    )


class _AssetFactsBuilder:
    """Accumulate admitted asset metadata, never asset models or source bodies."""

    def __init__(self, report_id: str, job_id: str) -> None:
        self.original_to_normalized: dict[str, str] = {}
        self.normalized_sizes: dict[str, int] = {}
        self.evidence_targets: dict[tuple[str, str], list[str]] = {}
        self.asset_count = 0
        self.declared_total = 0
        self.provenance_records = 0
        self.provenance_scalars = 0
        self.provenance_bytes = 0
        self.valid = all(self._admit_provenance_value(value) for value in (report_id, job_id))

    def _admit_provenance_value(self, value: object) -> bool:
        if not isinstance(value, str):
            return False
        scalar_size = len(value)
        if scalar_size > _MAX_SOURCE_AUTHORITY_PROVENANCE_SCALARS - self.provenance_scalars:
            return False
        try:
            encoded_size = len(value.encode("utf-8"))
        except UnicodeEncodeError:
            return False
        if encoded_size > _MAX_SOURCE_AUTHORITY_PROVENANCE_BYTES - self.provenance_bytes:
            return False
        self.provenance_scalars += scalar_size
        self.provenance_bytes += encoded_size
        return True

    def add(self, asset: JSAsset) -> bool:
        if not self.valid:
            return False
        self.valid = self._admit_asset(asset)
        return self.valid

    def _admit_asset(self, asset: JSAsset) -> bool:
        if self.asset_count >= _MAX_SOURCE_AUTHORITY_ASSETS:
            return False
        self.asset_count += 1
        normalized_hash = asset.normalized_hash or asset.content_hash
        if (
            not _is_sha256(asset.content_hash)
            or not _is_sha256(normalized_hash)
            or isinstance(asset.size, bool)
            or not isinstance(asset.size, int)
            or not 0 <= asset.size <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
        ):
            return False
        if len(asset.provenance) > _MAX_SOURCE_AUTHORITY_PROVENANCE_RECORDS - self.provenance_records:
            return False
        self.provenance_records += len(asset.provenance)
        if not all(
            self._admit_provenance_value(value) for value in (asset.id, asset.url, asset.source.value)
        ):
            return False
        for item in asset.provenance:
            if not all(
                self._admit_provenance_value(value)
                for value in (item.url, item.initiator, item.load_context, item.method.value)
            ):
                return False
        previous_hash = self.original_to_normalized.setdefault(asset.content_hash, normalized_hash)
        if not hmac.compare_digest(previous_hash, normalized_hash):
            return False
        self.evidence_targets.setdefault((asset.url, asset.content_hash), []).append(normalized_hash)
        previous_size = self.normalized_sizes.get(normalized_hash)
        if previous_size is None:
            if asset.size > MAX_SOURCE_AUTHORITY_SCAN_BYTES - self.declared_total:
                return False
            self.declared_total += asset.size
            self.normalized_sizes[normalized_hash] = asset.size
        elif previous_size != asset.size:
            return False
        return True

    def finish(self) -> _AssetFacts | None:
        if not self.valid:
            return None
        return _AssetFacts(
            original_to_normalized=self.original_to_normalized,
            normalized_sizes=self.normalized_sizes,
            normalized_content={},
            evidence_targets={key: tuple(value) for key, value in self.evidence_targets.items()},
        )


def _asset_facts(
    report: Report,
    *,
    require_content: bool,
    source_reader: ReportSourceReader | None = None,
) -> _AssetFacts | None:
    if source_reader is not None and (
        type(source_reader) is not ReportSourceReader or not source_reader.matches_report(report)
    ):
        return None
    if len(report.assets) > _MAX_SOURCE_AUTHORITY_ASSETS:
        return None
    builder = _AssetFactsBuilder(report.id, report.job_id)
    if not builder.valid:
        return None
    normalized_content: dict[str, bytes] = {}
    verification_total = 0
    for asset_index, asset in enumerate(report.assets):
        if not builder.add(asset):
            return None
        if require_content:
            normalized_hash = asset.normalized_hash or asset.content_hash
            if asset.size > MAX_SOURCE_AUTHORITY_SCAN_BYTES - verification_total:
                return None
            verification_total += asset.size
            content = (
                asset.content if source_reader is None
                else source_reader.content_for_asset(asset_index)
            )
            if (
                not isinstance(content, bytes)
                or len(content) != asset.size
                or hashlib.sha256(content).hexdigest() != normalized_hash
            ):
                return None
            previous_content = (
                normalized_content.setdefault(normalized_hash, content)
                if source_reader is None else source_reader[normalized_hash]
            )
            if previous_content != content:
                return None
            del content, previous_content
    facts = builder.finish()
    if facts is None:
        return None
    return _AssetFacts(
        original_to_normalized=facts.original_to_normalized,
        normalized_sizes=facts.normalized_sizes,
        normalized_content=normalized_content if source_reader is None else source_reader,
        evidence_targets=facts.evidence_targets,
    )


def _evidence_target(facts: _AssetFacts, finding: Finding) -> str | None:
    matches = facts.evidence_targets.get(
        (finding.evidence.file_url, finding.evidence.file_hash),
        (),
    )
    return matches[0] if len(matches) == 1 else None


def _pattern_digest(
    master_key: bytes,
    *,
    content_hash: str,
    content_size: int,
    byte_start: int,
    byte_end: int,
    raw: bytes,
) -> str:
    key = _derived_key(master_key, _WITNESS_KEY_DOMAIN)
    digest = hmac.new(key, _WITNESS_MESSAGE_DOMAIN, hashlib.sha256)
    for value in (
        content_hash.encode("ascii"),
        content_size.to_bytes(8, "big"),
        byte_start.to_bytes(8, "big"),
        byte_end.to_bytes(8, "big"),
        raw,
    ):
        digest.update(len(value).to_bytes(8, "big"))
        digest.update(value)
    return digest.hexdigest()


def _authority_record(authority: SourceRedactionAuthority) -> dict[str, object]:
    return authority.model_dump(mode="json", exclude={"authentication"})


def _authority_authentication(
    authority: SourceRedactionAuthority,
    master_key: bytes,
) -> str | None:
    try:
        encoded = _canonical_json(_authority_record(authority))
    except (TypeError, UnicodeError, ValueError):
        return None
    if len(encoded) > _MAX_SOURCE_AUTHORITY_AUTHENTICATION_BYTES:
        return None
    key = _derived_key(master_key, _AUTHORITY_KEY_DOMAIN)
    return hmac.new(key, _AUTHORITY_MESSAGE_DOMAIN + encoded, hashlib.sha256).hexdigest()


def _validate_authority_material(
    authority: SourceRedactionAuthority,
    report_head_key: bytes,
    *,
    report_id: str,
    job_id: str,
    subject_material: bytes,
    asset_material: bytes,
    asset_sizes: Mapping[str, int],
    secret_count: int,
) -> bool:
    if (
        type(authority) is not SourceRedactionAuthority
        or any(type(witness) is not SourceSecretWitness for witness in authority.witnesses)
        or authority.report_id != report_id
        or authority.job_id != job_id
        or authority.raw_pattern_count > secret_count
        or sum(witness.byte_end - witness.byte_start for witness in authority.witnesses)
        != authority.raw_pattern_bytes
    ):
        return False
    subject_commitment = _subject_commitment_from_material(
        subject_material,
        report_head_key,
    )
    asset_commitment = _asset_commitment_from_material(
        asset_material,
        report_head_key,
    )
    if not hmac.compare_digest(
        authority.secret_subject_commitment,
        subject_commitment,
    ) or not hmac.compare_digest(
        authority.asset_set_commitment,
        asset_commitment,
    ):
        return False
    for witness in authority.witnesses:
        if asset_sizes.get(witness.content_hash) != witness.content_size:
            return False
    expected_authentication = _authority_authentication(authority, report_head_key)
    return expected_authentication is not None and hmac.compare_digest(
        expected_authentication,
        authority.authentication,
    )


def _validate_v2_authority_material(
    authority: SourceRedactionAuthorityV2,
    report_head_key: bytes,
    *,
    report_id: str,
    job_id: str,
    subject_material: bytes,
    asset_material: bytes,
    asset_sizes: Mapping[str, int],
    secret_finding_ids: Sequence[str],
) -> bool:
    if (
        type(authority) is not SourceRedactionAuthorityV2
        or any(type(recipe) is not SourceRedactionRecipe for recipe in authority.recipes)
        or any(
            type(segment) is not SourceRedactionRecipeSegment
            for recipe in authority.recipes
            for segment in recipe.segments
        )
        or any(
            type(interval) is not SourceProtectedInterval
            for interval in authority.protected_intervals
        )
        or len(authority.protected_intervals) > _MAX_V2_PROTECTED_INTERVALS
        or authority.report_id != report_id
        or authority.job_id != job_id
        or authority.decode_profile != _V2_DECODE_PROFILE
    ):
        return False
    expected_finding_ids = tuple(sorted(secret_finding_ids))
    actual_finding_ids = tuple(sorted(recipe.finding_id for recipe in authority.recipes))
    if (
        len(set(expected_finding_ids)) != len(expected_finding_ids)
        or actual_finding_ids != expected_finding_ids
        or len({recipe.pattern_authentication for recipe in authority.recipes})
        != authority.raw_pattern_count
        or (not authority.recipes and not authority.protected_intervals)
    ):
        return False
    segment_count = 0
    source_work = 0
    decoded_work = 0
    for recipe in authority.recipes:
        if asset_sizes.get(recipe.content_hash) != recipe.content_size:
            return False
        for segment in recipe.segments:
            segment_count += 1
            source_width = segment.byte_end - segment.byte_start
            decoded_width = segment.value_end - segment.value_start
            if (
                segment_count > _MAX_V2_RECIPE_SEGMENTS
                or source_width > _MAX_V2_RECIPE_SOURCE_BYTES - source_work
                or decoded_width > _MAX_V2_RECIPE_DECODE_SCALARS - decoded_work
            ):
                return False
            source_work += source_width
            decoded_work += decoded_width
    interval_keys = tuple(
        (
            interval.content_hash,
            interval.content_size,
            interval.byte_start,
            interval.byte_end,
        )
        for interval in authority.protected_intervals
    )
    if interval_keys != tuple(sorted(interval_keys)) or len(set(interval_keys)) != len(
        interval_keys
    ):
        return False
    protected_work = 0
    for interval in authority.protected_intervals:
        source_width = interval.byte_end - interval.byte_start
        if (
            asset_sizes.get(interval.content_hash) != interval.content_size
            or interval.byte_end > interval.content_size
            or source_width <= 0
            or source_width > _MAX_V2_PROTECTED_SOURCE_BYTES - protected_work
        ):
            return False
        protected_work += source_width
    subject_commitment = _v2_subject_commitment_from_material(
        subject_material,
        report_head_key,
    )
    asset_commitment = _v2_asset_commitment_from_material(
        asset_material,
        report_head_key,
    )
    if not hmac.compare_digest(
        authority.secret_subject_commitment,
        subject_commitment,
    ) or not hmac.compare_digest(
        authority.asset_set_commitment,
        asset_commitment,
    ):
        return False
    expected_authentication = _v2_authority_authentication(authority, report_head_key)
    return expected_authentication is not None and hmac.compare_digest(
        expected_authentication,
        authority.authentication,
    )


def _validate_source_redaction_authority_v2(
    report: Report,
    report_head_key: bytes,
    authority: SourceRedactionAuthorityV2,
    secrets: Sequence[Finding],
) -> bool:
    try:
        if not _subject_work_is_admitted(report, secrets) or any(
            not _finding_has_canonical_mask_state(finding) for finding in secrets
        ):
            return False
        facts = _asset_facts(report, require_content=False)
        subject_material = _v2_subject_material(report, secrets, admitted=True)
        asset_material = _asset_material(report, admitted=True)
        if facts is None or subject_material is None or asset_material is None:
            return False
        return _validate_v2_authority_material(
            authority,
            report_head_key,
            report_id=report.id,
            job_id=report.job_id,
            subject_material=subject_material,
            asset_material=asset_material,
            asset_sizes=facts.normalized_sizes,
            secret_finding_ids=tuple(finding.id for finding in secrets),
        )
    except (TypeError, UnicodeError, ValueError):
        return False


def validate_source_redaction_authority(report: Report, report_head_key: bytes) -> bool:
    """Validate the inner authority and every report-recomputable premise."""
    authority = report.source_redaction_authority
    secrets = _secret_findings(report)
    if secrets is None:
        return False
    if not secrets:
        if authority is None:
            return True
        if type(authority) is SourceRedactionAuthorityV2:
            return _validate_source_redaction_authority_v2(
                report,
                report_head_key,
                authority,
                secrets,
            )
        return False
    if authority is None:
        return False
    if type(authority) is SourceRedactionAuthorityV2:
        return _validate_source_redaction_authority_v2(
            report,
            report_head_key,
            authority,
            secrets,
        )
    if type(authority) is not SourceRedactionAuthority or any(
        type(witness) is not SourceSecretWitness for witness in authority.witnesses
    ):
        return False
    try:
        if not _subject_work_is_admitted(report, secrets):
            return False
        if any(not _finding_has_canonical_mask_state(finding) for finding in secrets):
            return False
        facts = _asset_facts(report, require_content=False)
        if facts is None:
            return False
        for finding in secrets:
            if (
                _proof_premises(finding, raw_scalar_length=None) is None
                or _evidence_target(facts, finding) is None
            ):
                return False
        subject_material = _subject_material(report, secrets, admitted=True)
        asset_material = _asset_material(report, admitted=True)
        if subject_material is None or asset_material is None:
            return False
        return _validate_authority_material(
            authority,
            report_head_key,
            report_id=report.id,
            job_id=report.job_id,
            subject_material=subject_material,
            asset_material=asset_material,
            asset_sizes=facts.normalized_sizes,
            secret_count=len(secrets),
        )
    except (TypeError, UnicodeError, ValueError):
        return False


def _pattern_scanner(
    raw_values: tuple[str, ...],
    expanded_values: tuple[str, ...],
) -> _BytePatternScanner | None:
    expanded = set(expanded_values)
    owners: dict[str, set[int]] = {value: set() for value in expanded_values}
    exact_owners: dict[str, set[int]] = {value: set() for value in expanded_values}
    for owner, raw in enumerate(raw_values):
        for variant in semantic_secret_variants(raw):
            if variant in expanded:
                owners[variant].add(owner)
        if raw in expanded:
            exact_owners[raw].add(owner)
    patterns: list[_Pattern] = []
    try:
        for value in expanded_values:
            encoded = value.encode("utf-8")
            if not encoded or not owners[value]:
                return None
            patterns.append(
                _Pattern(
                    value=encoded,
                    owners=frozenset(owners[value]),
                    exact_owners=frozenset(exact_owners[value]),
                )
            )
    except UnicodeEncodeError:
        return None
    return _BytePatternScanner(patterns)


def _line_starts(content: bytes) -> array[int] | None:
    try:
        return normalized_utf8_line_starts(content)
    except NormalizedSourceLineIndexError:
        return None


def _column_positions(line_text: str, target: int) -> tuple[_ColumnPosition, ...]:
    indices: dict[int, set[_ColumnConvention]] = {}
    if target <= len(line_text):
        indices.setdefault(target, set()).add("codepoint")

    utf16_units = 0
    utf16_index: int | None = None
    for index, character in enumerate(line_text):
        if utf16_units == target:
            utf16_index = index
            break
        utf16_units += 2 if ord(character) > 0xFFFF else 1
        if utf16_units > target:
            break
    else:
        if utf16_units == target:
            utf16_index = len(line_text)
    if utf16_index is not None:
        indices.setdefault(utf16_index, set()).add("utf16")

    positions: list[_ColumnPosition] = []
    for index, conventions in sorted(indices.items()):
        prefix = line_text[:index]
        positions.append(
            _ColumnPosition(
                byte_offset=len(prefix.encode("utf-8")),
                codepoint_column=index,
                utf16_column=len(prefix.encode("utf-16-le")) // 2,
                conventions=frozenset(conventions),
            )
        )
    return tuple(positions)


def _evidence_witness_span(
    content: bytes,
    line_context: _EvidenceLine,
    positions: tuple[_ColumnPosition, ...],
    finding: Finding,
    raw: bytes,
    raw_text: str,
) -> tuple[int, int] | None:
    line = finding.evidence.line
    if any(terminator in raw_text for terminator in ("\r", "\n", "\u2028", "\u2029")):
        return None
    compatible: set[tuple[int, int]] = set()
    for candidate in positions:
        byte_start = line_context.byte_start + candidate.byte_offset
        byte_end = byte_start + len(raw)
        if byte_end > line_context.byte_end or content[byte_start:byte_end] != raw:
            continue
        conventions = candidate.conventions
        evidence_end_line = finding.evidence.end_line
        evidence_end_column = finding.evidence.end_column
        if evidence_end_line is not None:
            if evidence_end_line != line or evidence_end_column is None:
                continue
            codepoint_end = candidate.codepoint_column + len(raw_text)
            utf16_end = candidate.utf16_column + len(raw_text.encode("utf-16-le")) // 2
            conventions = frozenset(
                convention
                for convention in conventions
                if (convention == "codepoint" and evidence_end_column == codepoint_end)
                or (convention == "utf16" and evidence_end_column == utf16_end)
            )
        if conventions:
            compatible.add((byte_start, byte_end))
    return next(iter(compatible)) if len(compatible) == 1 else None


def _report_requires_v2(
    report: Report,
    secrets: Sequence[Finding],
) -> bool:
    if type(
        report.source_redaction_authority
    ) is SourceRedactionAuthorityV2 or _report_declares_source_protection(report):
        return True
    for finding in secrets:
        static_composed = finding.metadata.get("static_composed")
        if "static_composed" in finding.metadata and not isinstance(
            static_composed,
            bool,
        ):
            return True
        if static_composed is True:
            return True
        present, provenance = _decoded_provenance(finding)
        if present and (
            provenance is None or any(segment.kind == "escape" for segment in provenance.segments)
        ):
            return True
    return False


def _utf8_width(character: str) -> int:
    value = ord(character)
    if value <= 0x7F:
        return 1
    if value <= 0x7FF:
        return 2
    if value <= 0xFFFF:
        return 3
    return 4


def _codepoint_to_utf8_offsets(
    content: bytes,
    coordinates: Sequence[int],
) -> dict[int, int] | None:
    if _line_starts(content) is None:
        return None
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    targets = tuple(sorted(set(coordinates)))
    if not targets or targets[0] < 0 or targets[-1] > len(text):
        return None
    resolved: dict[int, int] = {}
    target_index = 0
    byte_offset = 0
    for codepoint_offset, character in enumerate(text):
        while target_index < len(targets) and targets[target_index] == codepoint_offset:
            resolved[targets[target_index]] = byte_offset
            target_index += 1
        byte_offset += _utf8_width(character)
    while target_index < len(targets) and targets[target_index] == len(text):
        resolved[targets[target_index]] = byte_offset
        target_index += 1
    return resolved if target_index == len(targets) else None


def _prepared_source_protected_intervals(
    report: Report,
    facts: _AssetFacts,
    normalized_content: Mapping[str, bytes],
) -> tuple[_PreparedProtectedInterval, ...] | None:
    handoffs = _source_protection_handoffs(report)
    if handoffs is None:
        return None
    targets: list[tuple[str, int, int]] = []
    for finding, interval in handoffs:
        content_hash = _evidence_target(facts, finding)
        if content_hash is None or content_hash not in normalized_content:
            return None
        targets.append(
            (
                content_hash,
                interval.codepoint_start,
                interval.codepoint_end,
            )
        )
    return _prepared_source_protected_targets(targets, facts, normalized_content)


def _prepared_source_protected_targets(
    targets: Sequence[tuple[str, int, int]],
    facts: _AssetFacts,
    normalized_content: Mapping[str, bytes],
) -> tuple[_PreparedProtectedInterval, ...] | None:
    coordinates_by_hash: dict[str, set[int]] = {}
    for content_hash, codepoint_start, codepoint_end in targets:
        if content_hash not in normalized_content:
            return None
        coordinates = coordinates_by_hash.setdefault(content_hash, set())
        coordinates.add(codepoint_start)
        coordinates.add(codepoint_end)

    offsets_by_hash: dict[str, Mapping[int, int]] = {}
    for content_hash, coordinates in coordinates_by_hash.items():
        offsets = _codepoint_to_utf8_offsets(
            normalized_content[content_hash],
            tuple(coordinates),
        )
        if offsets is None:
            return None
        offsets_by_hash[content_hash] = offsets

    records: set[tuple[str, int, int, int]] = set()
    source_work = 0
    for content_hash, codepoint_start, codepoint_end in targets:
        resolved_offsets = offsets_by_hash.get(content_hash)
        content_size = facts.normalized_sizes.get(content_hash)
        if resolved_offsets is None or content_size is None:
            return None
        byte_start = resolved_offsets.get(codepoint_start)
        byte_end = resolved_offsets.get(codepoint_end)
        if byte_start is None or byte_end is None or byte_end <= byte_start:
            return None
        record = (content_hash, content_size, byte_start, byte_end)
        if record in records:
            continue
        source_width = byte_end - byte_start
        if source_width > _MAX_V2_PROTECTED_SOURCE_BYTES - source_work:
            return None
        source_work += source_width
        records.add(record)
    if len(records) > _MAX_V2_PROTECTED_INTERVALS:
        return None
    return tuple(
        _PreparedProtectedInterval(
            content_hash=content_hash,
            content_size=content_size,
            byte_start=byte_start,
            byte_end=byte_end,
        )
        for content_hash, content_size, byte_start, byte_end in sorted(records)
    )


def _decode_v2_recipe_segment(
    content: bytes,
    segment: _PreparedRecipeSegment | SourceRedactionRecipeSegment,
) -> str | None:
    fragment_bytes = content[segment.byte_start : segment.byte_end]
    try:
        fragment = fragment_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if segment.decode_mode == "utf8_identity_v1":
        decoded_value = fragment
    elif segment.decode_mode == "js_string_escape_v1":
        decoded = decode_js_string_literal(
            f'"{fragment}"',
            max_source_characters=MAX_JS_LITERAL_SOURCE_CHARACTERS,
        )
        if not decoded.complete or not decoded.valid:
            return None
        decoded_value = decoded.value
    elif segment.decode_mode == "js_template_escape_v1":
        decoded = decode_js_template_element(
            fragment,
            max_source_characters=MAX_JS_LITERAL_SOURCE_CHARACTERS,
        )
        if not decoded.complete or not decoded.valid:
            return None
        decoded_value = decoded.value
    else:
        return None
    return decoded_value if len(decoded_value) == segment.value_end - segment.value_start else None


def _prepared_v2_provenance_recipe(
    finding: Finding,
    facts: _AssetFacts,
    *,
    byte_offsets: Mapping[int, int] | None = None,
) -> _PreparedRecipe | None:
    present, provenance = _decoded_provenance(finding)
    if not present or provenance is None:
        return None
    if (
        "decoded_payload" in finding.metadata or finding.metadata.get("virtual_source") is True
        or provenance.file_hash != finding.evidence.file_hash
        or provenance.value_end - provenance.value_start != len(finding.extracted_value)
    ):
        return None
    content_hash = _evidence_target(facts, finding)
    if content_hash is None:
        return None
    content = facts.normalized_content.get(content_hash)
    content_size = facts.normalized_sizes.get(content_hash)
    if content is None or content_size is None or len(content) != content_size:
        return None
    coordinates = tuple(
        coordinate
        for segment in provenance.segments
        for coordinate in (segment.source_start, segment.source_end)
    )
    if byte_offsets is None:
        byte_offsets = _codepoint_to_utf8_offsets(content, coordinates)
        if byte_offsets is None:
            return None
    elif any(coordinate not in byte_offsets for coordinate in coordinates):
        return None
    prepared_segments: list[_PreparedRecipeSegment] = []
    decoded_parts: list[str] = []
    source_work = 0
    for segment in provenance.segments:
        byte_start = byte_offsets[segment.source_start]
        byte_end = byte_offsets[segment.source_end]
        source_width = byte_end - byte_start
        if byte_end <= byte_start or source_width > _MAX_V2_RECIPE_SOURCE_BYTES - source_work:
            return None
        source_work += source_width
        if segment.kind == "identity":
            decode_mode: Literal[
                "utf8_identity_v1",
                "js_string_escape_v1",
                "js_template_escape_v1",
            ] = "utf8_identity_v1"
        elif segment.mode == "string":
            decode_mode = "js_string_escape_v1"
        else:
            decode_mode = "js_template_escape_v1"
        prepared_segment = _PreparedRecipeSegment(
            value_start=segment.value_start - provenance.value_start,
            value_end=segment.value_end - provenance.value_start,
            byte_start=byte_start,
            byte_end=byte_end,
            decode_mode=decode_mode,
        )
        decoded = _decode_v2_recipe_segment(content, prepared_segment)
        if decoded is None:
            return None
        prepared_segments.append(prepared_segment)
        decoded_parts.append(decoded)
    decoded_value = "".join(decoded_parts)
    try:
        raw = finding.extracted_value.encode("utf-8")
        decoded_raw = decoded_value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if not hmac.compare_digest(decoded_raw, raw):
        return None
    return _PreparedRecipe(
        finding_id=finding.id,
        content_hash=content_hash,
        content_size=content_size,
        segments=tuple(prepared_segments),
        raw=raw,
    )


def _prepared_v2_identity_recipe(
    finding: Finding,
    facts: _AssetFacts,
    *,
    remaining_evidence_work: int,
    line_starts: array[int] | None = None,
) -> tuple[_PreparedRecipe, int] | None:
    if "decoded_payload" in finding.metadata or finding.metadata.get("virtual_source") is True:
        return None
    content_hash = _evidence_target(facts, finding)
    if content_hash is None:
        return None
    content = facts.normalized_content.get(content_hash)
    content_size = facts.normalized_sizes.get(content_hash)
    if content is None or content_size is None:
        return None
    try:
        raw = finding.extracted_value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    mode = _proof_premises(
        finding,
        raw_scalar_length=len(finding.extracted_value),
    )
    starts = line_starts if line_starts is not None else _line_starts(content)
    if mode is None or starts is None or finding.evidence.line > len(starts):
        return None
    line_start = int(starts[finding.evidence.line - 1])
    line_end = (
        int(starts[finding.evidence.line]) if finding.evidence.line < len(starts) else len(content)
    )
    work = line_end - line_start + len(raw)
    if work > remaining_evidence_work:
        return None
    try:
        line_text = content[line_start:line_end].decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    target_column = finding.evidence.column + (0 if mode == "source_assignment" else 1)
    span = _evidence_witness_span(
        content,
        _EvidenceLine(
            byte_start=line_start,
            byte_end=line_end,
            text=line_text,
        ),
        _column_positions(line_text, target_column),
        finding,
        raw,
        finding.extracted_value,
    )
    if span is None:
        return None
    return (
        _PreparedRecipe(
            finding_id=finding.id,
            content_hash=content_hash,
            content_size=content_size,
            segments=(
                _PreparedRecipeSegment(
                    value_start=0,
                    value_end=len(finding.extracted_value),
                    byte_start=span[0],
                    byte_end=span[1],
                    decode_mode="utf8_identity_v1",
                ),
            ),
            raw=raw,
        ),
        work,
    )


def _v2_secret_is_admitted(finding: Finding) -> bool:
    canonical = _finding_has_canonical_mask_state(finding)
    if not canonical and (not finding.extracted_value or len(finding.extracted_value) > 65_536):
        return False
    for name in ("virtual_source", "static_composed", "source_assignment_match"):
        if name in finding.metadata and not isinstance(finding.metadata[name], bool):
            return False
    if "decoded_payload" in finding.metadata or finding.metadata.get("virtual_source") is True:
        return False
    present, provenance = _decoded_provenance(finding)
    if present:
        evidence = finding.evidence
        if (
            provenance is None
            or not _is_sha256(provenance.file_hash)
            or not hmac.compare_digest(provenance.file_hash, evidence.file_hash)
            or (
                not canonical
                and provenance.value_end - provenance.value_start != len(finding.extracted_value)
            )
            or isinstance(evidence.line, bool)
            or not isinstance(evidence.line, int)
            or not 1 <= evidence.line <= _MAX_SOURCE_AUTHORITY_LINES
            or isinstance(evidence.column, bool)
            or not isinstance(evidence.column, int)
            or not 0 <= evidence.column <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
            or (evidence.end_line is None) != (evidence.end_column is None)
            or (
                evidence.end_line is not None
                and (
                    isinstance(evidence.end_line, bool)
                    or not isinstance(evidence.end_line, int)
                    or not 1 <= evidence.end_line <= _MAX_SOURCE_AUTHORITY_LINES
                    or isinstance(evidence.end_column, bool)
                    or not isinstance(evidence.end_column, int)
                    or not 0 <= evidence.end_column <= MAX_SOURCE_AUTHORITY_SCAN_BYTES
                )
            )
        ):
            return False
    elif (
        finding.metadata.get("static_composed") is True
        or _proof_premises(
            finding,
            raw_scalar_length=(None if canonical else len(finding.extracted_value)),
        )
        is None
    ):
        return False
    return True


def _v2_authority_admission(
    report: Report,
) -> tuple[tuple[Finding, ...], _AssetFacts] | None:
    if len(report.assets) > _MAX_SOURCE_AUTHORITY_ASSETS:
        return None
    secrets = _secret_findings(report)
    handoffs = _source_protection_handoffs(report)
    existing_interval_authority = (
        report.source_redaction_authority
        if type(report.source_redaction_authority) is SourceRedactionAuthorityV2
        else None
    )
    if (
        secrets is None
        or handoffs is None
        or (
            not secrets
            and not handoffs
            and (
                existing_interval_authority is None
                or not existing_interval_authority.protected_intervals
            )
        )
        or not _subject_work_is_admitted(report, secrets)
        or len({finding.id for finding in secrets}) != len(secrets)
        or any(not finding.id for finding in secrets)
    ):
        return None
    if any(not _v2_secret_is_admitted(finding) for finding in secrets):
        return None
    facts = _asset_facts(report, require_content=False)
    protected_findings = tuple(finding for finding, _interval in handoffs)
    if facts is None or any(
        _evidence_target(facts, finding) is None for finding in (*secrets, *protected_findings)
    ):
        return None
    return secrets, facts


def _snapshot_source_redaction_authority_v2(
    authority: SourceRedactionAuthorityV2,
) -> SourceRedactionAuthorityV2 | None:
    try:
        snapshot = _snapshot_source_redaction_authority(authority)
    except (TypeError, ValueError):
        return None
    return snapshot if type(snapshot) is SourceRedactionAuthorityV2 else None


def _prepare_admitted_source_redaction_authority_v2(
    report: Report,
    committed: Report | _CommittedAuthorityInputs,
    admission: tuple[tuple[Finding, ...], _AssetFacts],
    committed_admission: tuple[tuple[Finding, ...], _AssetFacts] | None,
    existing_authority: SourceRedactionAuthorityV2 | None,
    source_reader: ReportSourceReader | None = None,
) -> _PreparedSourceRedactionAuthorityV2 | None:
    """Prepare bounded authenticated decode recipes without retaining source text."""

    secrets, _declared_facts = admission
    if isinstance(committed, _CommittedAuthorityInputs):
        committed_secrets: tuple[Finding, ...] = ()
        committed_facts = committed.facts
        committed_asset_count = committed.asset_count
        committed_secret_count = committed.secret_count
    else:
        if committed_admission is None:
            return None
        committed_secrets, committed_facts = committed_admission
        committed_asset_count = len(committed.assets)
        committed_secret_count = len(committed_secrets)
    canonical = tuple(_finding_has_canonical_mask_state(finding) for finding in secrets)
    if (
        committed.id != report.id
        or committed.job_id != report.job_id
        or committed_asset_count != len(report.assets)
        or committed_secret_count != len(secrets)
    ):
        return None
    proof_subject_material = _v2_subject_material(report, secrets, admitted=True)
    subject_material = (
        committed.subject_material if isinstance(committed, _CommittedAuthorityInputs)
        else _v2_subject_material(committed, committed_secrets, admitted=True)
    )
    proof_asset_material = _asset_material(report, admitted=True)
    asset_material = (
        committed.asset_material if isinstance(committed, _CommittedAuthorityInputs)
        else _asset_material(committed, admitted=True)
    )
    if (
        proof_subject_material is None
        or subject_material is None
        or proof_asset_material is None
        or asset_material is None
        or not hmac.compare_digest(proof_subject_material, subject_material)
        or not hmac.compare_digest(proof_asset_material, asset_material)
    ):
        return None
    secret_finding_ids = (
        committed.secret_finding_ids if isinstance(committed, _CommittedAuthorityInputs)
        else tuple(sorted(finding.id for finding in committed_secrets))
    )
    asset_sizes = tuple(sorted(committed_facts.normalized_sizes.items()))
    proof_handoffs = _source_protection_handoffs(report)
    committed_handoffs = (
        committed.protected_targets if isinstance(committed, _CommittedAuthorityInputs)
        else _source_protection_handoffs(committed)
    )
    if proof_handoffs is None or committed_handoffs is None:
        return None
    if all(canonical) and existing_authority is not None and not proof_handoffs:
        snapshot = _snapshot_source_redaction_authority_v2(existing_authority)
        if snapshot is None:
            return None
        return _PreparedSourceRedactionAuthorityV2(
            report_id=report.id,
            job_id=report.job_id,
            subject_material=subject_material,
            asset_material=asset_material,
            asset_sizes=asset_sizes,
            secret_count=committed_secret_count,
            secret_finding_ids=secret_finding_ids,
            reuse_existing=True,
            existing_authority=snapshot,
        )
    source_facts = _asset_facts(
        report, require_content=True,
        **({"source_reader": source_reader} if source_reader is not None else {}),
    )
    if source_facts is None:
        return None
    proof_protected_intervals = _prepared_source_protected_intervals(
        report,
        source_facts,
        source_facts.normalized_content,
    )
    committed_protected_intervals = (
        _prepared_source_protected_targets(
            committed.protected_targets, committed_facts, source_facts.normalized_content,
        ) if isinstance(committed, _CommittedAuthorityInputs)
        else _prepared_source_protected_intervals(
            committed, committed_facts, source_facts.normalized_content,
        )
    )
    if (
        proof_protected_intervals is None
        or committed_protected_intervals is None
        or proof_protected_intervals != committed_protected_intervals
    ):
        return None
    if any(canonical):
        return None

    admitted: dict[str, bytes] = {}
    admitted_bytes = 0
    try:
        for finding in secrets:
            value = finding.extracted_value
            if value in admitted:
                continue
            encoded = value.encode("utf-8")
            if len(admitted) >= 4096 or len(encoded) > 16_384 - admitted_bytes:
                return None
            admitted[value] = encoded
            admitted_bytes += len(encoded)
        raw_values = tuple(sorted(admitted))
        pairs, _exact_masks, expanded_pattern_bytes = build_semantic_secret_candidates(
            (value, REDACTED) for value in raw_values
        )
    except (SecretPatternBudgetExceeded, UnicodeEncodeError):
        return None
    if secrets and (not raw_values or not pairs):
        return None
    if not secrets and (raw_values or pairs or admitted_bytes or expanded_pattern_bytes):
        return None

    facts = source_facts
    provenance_by_finding_id: dict[str, _DecodedProvenance] = {}
    coordinates_by_content_hash: dict[str, set[int]] = {}
    provenance_segment_count = 0
    for finding in secrets:
        present, provenance = _decoded_provenance(finding)
        if not present:
            continue
        content_hash = _evidence_target(facts, finding)
        if provenance is None or content_hash is None:
            return None
        if len(provenance.segments) > _MAX_V2_RECIPE_SEGMENTS - provenance_segment_count:
            return None
        provenance_segment_count += len(provenance.segments)
        provenance_by_finding_id[finding.id] = provenance
        coordinates = coordinates_by_content_hash.setdefault(content_hash, set())
        for provenance_segment in provenance.segments:
            coordinates.add(provenance_segment.source_start)
            coordinates.add(provenance_segment.source_end)
    byte_offsets_by_content_hash: dict[str, Mapping[int, int]] = {}
    for content_hash, coordinates in coordinates_by_content_hash.items():
        content = facts.normalized_content.get(content_hash)
        if content is None:
            return None
        byte_offsets = _codepoint_to_utf8_offsets(
            content,
            tuple(coordinates),
        )
        if byte_offsets is None:
            return None
        byte_offsets_by_content_hash[content_hash] = byte_offsets

    recipes: list[_PreparedRecipe] = []
    segment_count = 0
    source_work = 0
    decoded_work = 0
    evidence_work = 0
    starts_by_hash: dict[str, array[int]] = {}
    for finding in secrets:
        provenance = provenance_by_finding_id.get(finding.id)
        if provenance is not None:
            content_hash = _evidence_target(facts, finding)
            if content_hash is None:
                return None
            recipe = _prepared_v2_provenance_recipe(
                finding,
                facts,
                byte_offsets=byte_offsets_by_content_hash.get(content_hash),
            )
        else:
            content_hash = _evidence_target(facts, finding)
            if content_hash is None:
                return None
            starts = starts_by_hash.get(content_hash)
            if starts is None:
                content = facts.normalized_content.get(content_hash)
                if content is None:
                    return None
                starts = _line_starts(content)
                if starts is None:
                    return None
                starts_by_hash[content_hash] = starts
            prepared_identity = _prepared_v2_identity_recipe(
                finding,
                facts,
                remaining_evidence_work=(MAX_SOURCE_AUTHORITY_SCAN_BYTES - evidence_work),
                line_starts=starts,
            )
            if prepared_identity is None:
                return None
            recipe, work = prepared_identity
            evidence_work += work
        if recipe is None or recipe.raw != admitted.get(finding.extracted_value):
            return None
        for prepared_segment in recipe.segments:
            segment_count += 1
            source_width = prepared_segment.byte_end - prepared_segment.byte_start
            decoded_width = prepared_segment.value_end - prepared_segment.value_start
            if (
                segment_count > _MAX_V2_RECIPE_SEGMENTS
                or source_width > _MAX_V2_RECIPE_SOURCE_BYTES - source_work
                or decoded_width > _MAX_V2_RECIPE_DECODE_SCALARS - decoded_work
            ):
                return None
            source_work += source_width
            decoded_work += decoded_width
        recipes.append(recipe)
    if len(recipes) != len(secrets):
        return None
    return _PreparedSourceRedactionAuthorityV2(
        report_id=report.id,
        job_id=report.job_id,
        subject_material=subject_material,
        asset_material=asset_material,
        asset_sizes=asset_sizes,
        secret_count=committed_secret_count,
        secret_finding_ids=secret_finding_ids,
        reuse_existing=False,
        recipes=tuple(recipes),
        protected_intervals=proof_protected_intervals,
        raw_pattern_count=len(raw_values),
        raw_pattern_bytes=admitted_bytes,
        expanded_pattern_count=len(pairs),
        expanded_pattern_bytes=expanded_pattern_bytes,
    )


def _authority_admission(
    report: Report,
) -> tuple[tuple[Finding, ...], _AssetFacts] | None:
    if len(report.assets) > _MAX_SOURCE_AUTHORITY_ASSETS:
        return None
    secrets = _secret_findings(report)
    if secrets is None or not secrets or not _subject_work_is_admitted(report, secrets):
        return None
    if any(
        not finding.extracted_value or len(finding.extracted_value) > 65_536 for finding in secrets
    ):
        return None
    for finding in secrets:
        is_canonical = _finding_has_canonical_mask_state(finding)
        if (
            _proof_premises(
                finding,
                raw_scalar_length=None if is_canonical else len(finding.extracted_value),
            )
            is None
        ):
            return None
    facts = _asset_facts(report, require_content=False)
    if facts is None or any(_evidence_target(facts, finding) is None for finding in secrets):
        return None
    return secrets, facts


def _prepare_admitted_source_redaction_authority(
    report: Report,
    committed: Report | _CommittedAuthorityInputs,
    admission: tuple[tuple[Finding, ...], _AssetFacts],
    committed_admission: tuple[tuple[Finding, ...], _AssetFacts] | None,
    existing_authority: SourceRedactionAuthority | None,
    source_reader: ReportSourceReader | None = None,
) -> PreparedSourceRedactionAuthority | None:
    """Perform the bounded key-independent proof pass before persistent state changes."""
    secrets, _declared_facts = admission
    if isinstance(committed, _CommittedAuthorityInputs):
        committed_secrets: tuple[Finding, ...] = ()
        committed_facts = committed.facts
        committed_asset_count = committed.asset_count
        committed_secret_count = committed.secret_count
    else:
        if committed_admission is None:
            return None
        committed_secrets, committed_facts = committed_admission
        committed_asset_count = len(committed.assets)
        committed_secret_count = len(committed_secrets)
    canonical = tuple(_finding_has_canonical_mask_state(finding) for finding in secrets)
    if (
        committed.id != report.id
        or committed.job_id != report.job_id
        or committed_asset_count != len(report.assets)
        or committed_secret_count != len(secrets)
    ):
        return None
    proof_subject_material = _subject_material(report, secrets, admitted=True)
    subject_material = (
        committed.subject_material if isinstance(committed, _CommittedAuthorityInputs)
        else _subject_material(committed, committed_secrets, admitted=True)
    )
    proof_asset_material = _asset_material(report, admitted=True)
    asset_material = (
        committed.asset_material if isinstance(committed, _CommittedAuthorityInputs)
        else _asset_material(committed, admitted=True)
    )
    if (
        proof_subject_material is None
        or subject_material is None
        or proof_asset_material is None
        or asset_material is None
        or not hmac.compare_digest(proof_subject_material, subject_material)
        or not hmac.compare_digest(proof_asset_material, asset_material)
    ):
        return None
    asset_sizes = tuple(sorted(committed_facts.normalized_sizes.items()))
    if all(canonical) and existing_authority is not None:
        if type(existing_authority) is not SourceRedactionAuthority or any(
            type(witness) is not SourceSecretWitness for witness in existing_authority.witnesses
        ):
            return None
        existing_snapshot = _snapshot_source_redaction_authority(
            existing_authority,
        )
        if type(existing_snapshot) is not SourceRedactionAuthority:
            return None
        return PreparedSourceRedactionAuthority(
            report_id=report.id,
            job_id=report.job_id,
            subject_material=subject_material,
            asset_material=asset_material,
            asset_sizes=asset_sizes,
            secret_count=committed_secret_count,
            reuse_existing=True,
            existing_authority=existing_snapshot,
        )
    if any(canonical):
        return None

    admitted: dict[str, bytes] = {}
    admitted_bytes = 0
    try:
        for finding in secrets:
            value = finding.extracted_value
            if value in admitted:
                continue
            encoded = value.encode("utf-8")
            if len(admitted) >= 4096 or len(encoded) > 16_384 - admitted_bytes:
                return None
            admitted[value] = encoded
            admitted_bytes += len(encoded)
        raw_values = tuple(sorted(admitted))
        raw_bytes = tuple(admitted[value] for value in raw_values)
        pairs, _exact_masks, expanded_pattern_bytes = build_semantic_secret_candidates(
            (value, REDACTED) for value in raw_values
        )
    except (SecretPatternBudgetExceeded, UnicodeEncodeError):
        return None
    raw_pattern_bytes = admitted_bytes
    if not pairs or not raw_values:
        return None
    scanner = _pattern_scanner(raw_values, tuple(value for value, _mask in pairs))
    facts = _asset_facts(
        report, require_content=True,
        **({"source_reader": source_reader} if source_reader is not None else {}),
    )
    if scanner is None or facts is None:
        return None

    first_witness: dict[int, tuple[str, int, int]] = {}
    scanned_total = 0
    match_work = 0
    starts_by_hash: dict[str, array[int]] = {}
    for content_hash in sorted(facts.normalized_content):
        content = facts.normalized_content[content_hash]
        if len(content) > MAX_SOURCE_AUTHORITY_SCAN_BYTES - scanned_total:
            return None
        scanned_total += len(content)
        try:
            content.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        scan_result = scanner.scan(
            content,
            max_work=MAX_SOURCE_AUTHORITY_MATCH_WORK - match_work,
        )
        if scan_result is None:
            return None
        scan_witnesses, work = scan_result
        match_work += work
        for owner, span in scan_witnesses.items():
            first_witness.setdefault(owner, (content_hash, span[0], span[1]))

    raw_owner = {value: index for index, value in enumerate(raw_values)}
    evidence_work = 0
    evidence_witnesses: dict[int, tuple[str, int, int]] = {}
    evidence_lines: dict[tuple[str, int], _EvidenceLine | None] = {}
    coordinate_positions: dict[
        tuple[str, int, int],
        tuple[_ColumnPosition, ...],
    ] = {}
    evidence_spans: dict[
        tuple[str, int, int, int | None, int | None, _ProofMode, int],
        tuple[int, int] | None,
    ] = {}
    for finding in secrets:
        normalized_hash = _evidence_target(facts, finding)
        owner = raw_owner[finding.extracted_value]
        if normalized_hash is None:
            return None
        content = facts.normalized_content[normalized_hash]
        starts = starts_by_hash.get(normalized_hash)
        if starts is None:
            starts = _line_starts(content)
            if starts is None:
                return None
            starts_by_hash[normalized_hash] = starts
        if finding.evidence.line > len(starts):
            return None
        line_start = int(starts[finding.evidence.line - 1])
        line_end = (
            int(starts[finding.evidence.line])
            if finding.evidence.line < len(starts)
            else len(content)
        )
        search_work = line_end - line_start + len(raw_bytes[owner])
        if search_work > MAX_SOURCE_AUTHORITY_SCAN_BYTES - evidence_work:
            return None
        evidence_work += search_work
        line_key = (normalized_hash, finding.evidence.line)
        if line_key not in evidence_lines:
            try:
                line_text = content[line_start:line_end].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                evidence_lines[line_key] = None
            else:
                evidence_lines[line_key] = _EvidenceLine(
                    byte_start=line_start,
                    byte_end=line_end,
                    text=line_text,
                )
        line_context = evidence_lines[line_key]
        if line_context is None:
            return None
        mode = _proof_premises(
            finding,
            raw_scalar_length=len(raw_values[owner]),
        )
        if mode is None:
            return None
        target_column = finding.evidence.column + (0 if mode == "source_assignment" else 1)
        position_key = (normalized_hash, finding.evidence.line, target_column)
        positions = coordinate_positions.get(position_key)
        if positions is None:
            positions = _column_positions(line_context.text, target_column)
            coordinate_positions[position_key] = positions
        span_key = (
            normalized_hash,
            finding.evidence.line,
            target_column,
            finding.evidence.end_line,
            finding.evidence.end_column,
            mode,
            owner,
        )
        if span_key not in evidence_spans:
            evidence_spans[span_key] = _evidence_witness_span(
                content,
                line_context,
                positions,
                finding,
                raw_bytes[owner],
                raw_values[owner],
            )
        evidence_span = evidence_spans[span_key]
        if evidence_span is None:
            return None
        start, end = evidence_span
        candidate = (normalized_hash, start, end)
        previous = evidence_witnesses.get(owner)
        if previous is None or candidate < previous:
            evidence_witnesses[owner] = candidate
    if len(first_witness) != len(raw_values):
        return None
    if len(evidence_witnesses) != len(raw_values):
        return None

    prepared_witnesses: list[_PreparedWitness] = []
    for owner, raw in enumerate(raw_bytes):
        content_hash, byte_start, byte_end = evidence_witnesses[owner]
        content_size = facts.normalized_sizes[content_hash]
        prepared_witnesses.append(
            _PreparedWitness(
                content_hash=content_hash,
                content_size=content_size,
                byte_start=byte_start,
                byte_end=byte_end,
                raw=raw,
            )
        )
    prepared_witnesses.sort(
        key=lambda witness: (
            witness.content_hash,
            witness.content_size,
            witness.byte_start,
            witness.byte_end,
            witness.raw,
        )
    )
    return PreparedSourceRedactionAuthority(
        report_id=report.id,
        job_id=report.job_id,
        subject_material=subject_material,
        asset_material=asset_material,
        asset_sizes=asset_sizes,
        secret_count=committed_secret_count,
        reuse_existing=False,
        witnesses=tuple(prepared_witnesses),
        raw_pattern_count=len(raw_values),
        raw_pattern_bytes=raw_pattern_bytes,
        expanded_pattern_count=len(pairs),
        expanded_pattern_bytes=expanded_pattern_bytes,
    )


def _prepare_from_sanitized_report(
    report: Report,
    sanitized: Report,
    admission: tuple[tuple[Finding, ...], _AssetFacts],
    existing_authority: SourceRedactionAuthority | None,
    source_reader: ReportSourceReader | None = None,
) -> PreparedSourceRedactionAuthority | None:
    if sanitized.source_redaction_authority is not None:
        return None
    committed_admission = _authority_admission(sanitized)
    if committed_admission is None:
        return None
    try:
        return _prepare_admitted_source_redaction_authority(
            report,
            sanitized,
            admission,
            committed_admission,
            existing_authority,
            source_reader,
        )
    except SourceUnavailable:
        return None


def _prepare_v2_from_sanitized_report(
    report: Report,
    sanitized: Report,
    admission: tuple[tuple[Finding, ...], _AssetFacts],
    existing_authority: SourceRedactionAuthorityV2 | None,
    source_reader: ReportSourceReader | None = None,
) -> _PreparedSourceRedactionAuthorityV2 | None:
    if sanitized.source_redaction_authority is not None:
        return None
    committed_admission = _v2_authority_admission(sanitized)
    if committed_admission is None:
        return None
    try:
        return _prepare_admitted_source_redaction_authority_v2(
            report,
            sanitized,
            admission,
            committed_admission,
            existing_authority,
            source_reader,
        )
    except SourceUnavailable:
        return None


def _source_authority_reuse_candidate(
    report: Report,
    admission: tuple[tuple[Finding, ...], _AssetFacts],
) -> SourceRedactionAuthority | None:
    secrets, _facts = admission
    if not secrets or not all(_has_sealed_finding_mask_state(finding) for finding in secrets):
        return None
    authority = report.source_redaction_authority
    if not isinstance(authority, SourceRedactionAuthority):
        return None
    try:
        snapshot = _snapshot_source_redaction_authority(authority)
    except (TypeError, ValueError):
        return None
    return snapshot if type(snapshot) is SourceRedactionAuthority else None


def _source_authority_v2_reuse_candidate(
    report: Report,
    admission: tuple[tuple[Finding, ...], _AssetFacts],
) -> SourceRedactionAuthorityV2 | None:
    secrets, _facts = admission
    handoffs = _source_protection_handoffs(report)
    if (
        handoffs is None
        or handoffs
        or not all(_has_sealed_finding_mask_state(finding) for finding in secrets)
    ):
        return None
    authority = report.source_redaction_authority
    if type(authority) is not SourceRedactionAuthorityV2:
        return None
    return _snapshot_source_redaction_authority_v2(authority)


def prepare_sanitized_source_redaction_authority(
    report: Report,
    *,
    recordwise_redaction: bool = False,
    source_reader: ReportSourceReader | None = None,
) -> tuple[
    Report,
    PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None,
]:
    """Prepare authority, releasing any stored source cached by the private reader."""
    try:
        return _prepare_sanitized_source_redaction_authority(
            report, recordwise_redaction=recordwise_redaction, source_reader=source_reader,
        )
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()


_NATIVE_AUTHORITY_PREPARATION = prepare_sanitized_source_redaction_authority


def _supports_owned_storage_preparation(preparer: object) -> bool:
    """Keep customized preparation/sanitization on its existing copying path."""
    from bundleInspector.reporter import redaction

    return (
        preparer is _NATIVE_AUTHORITY_PREPARATION
        and prepare_sanitized_source_redaction_authority is _NATIVE_AUTHORITY_PREPARATION
        and sanitize_report_copy is redaction._NATIVE_REPORT_SANITIZER
        and redaction.sanitize_report_copy is redaction._NATIVE_REPORT_SANITIZER
    )


def _prepare_owned_storage_authority(
    owned_snapshot: _OwnedStorageSnapshot,
    *,
    source_reader: ReportSourceReader | None = None,
) -> tuple[
    Report,
    PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None,
]:
    """Consume only a newly captured native storage snapshot, never a Report flag."""
    from bundleInspector.reporter.redaction import _OwnedStorageSnapshot

    if type(owned_snapshot) is not _OwnedStorageSnapshot:
        raise ValueError("invalid owned storage snapshot")
    report = owned_snapshot.report
    try:
        return _prepare_sanitized_source_redaction_authority(
            report, recordwise_redaction=True, source_reader=source_reader,
            _owned_snapshot=owned_snapshot,
        )
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()


def _consume_finalized_authority_records(
    projected: _SpooledSanitizedReport | _FinalizedSpooledReport,
    kind: Literal["assets", "findings"],
    consume: Callable[[Any], None],
) -> int:
    """Finish each replay even after semantic rejection, and close it on failure."""
    from bundleInspector.reporter.redaction import _UnsafeModelProjection

    expected = projected.count(kind)
    records = iter(projected.iter_records(kind))
    observed = 0
    try:
        for record in records:
            if observed >= expected:
                raise _UnsafeModelProjection("spooled report record count changed")
            observed += 1
            consume(record)
            del record
        if observed != expected:
            raise _UnsafeModelProjection("spooled report record count changed")
    finally:
        close = getattr(records, "close", None)
        if callable(close):
            close()
    return observed


def _committed_spooled_authority_inputs(
    projected: _SpooledSanitizedReport | _FinalizedSpooledReport,
    *,
    use_v2: bool,
) -> _CommittedAuthorityInputs | None:
    """Reduce finalized records to admitted material without retaining their graphs.

    Material is bounded by the existing 4/8 MiB canonical limits; fact strings
    retain the existing provenance budget. One decoded record may still be large.
    Assets and then findings must be fully replayed before a semantic rejection
    can return, matching the prior complete-list decoding/error boundary.
    """
    from bundleInspector.reporter.redaction import (
        _FinalizedSpooledReport,
        _SpooledSanitizedReport,
        _UnsafeModelProjection,
    )

    if type(projected) not in (_SpooledSanitizedReport, _FinalizedSpooledReport):
        raise _UnsafeModelProjection("invalid spooled authority projection")
    projected.validate_completed()
    header = projected.header
    valid = header.source_redaction_authority is None
    facts_builder = _AssetFactsBuilder(header.id, header.job_id)
    asset_records: list[bytes] = []
    empty_asset_material = _canonical_record_material(header.id, header.job_id, "assets", ())
    asset_records_size = 0
    if empty_asset_material is None:
        valid = False

    def consume_asset(asset: JSAsset) -> None:
        nonlocal valid, asset_records_size
        if not valid:
            return
        if not facts_builder.add(asset):
            valid = False
            asset_records.clear()
            return
        encoded = _asset_record_bytes(asset)
        if encoded is None or empty_asset_material is None:
            valid = False
            asset_records.clear()
            return
        candidate_size = (
            len(empty_asset_material) + asset_records_size + len(encoded)
            + (1 if asset_records else 0)
        )
        if candidate_size > _MAX_SOURCE_AUTHORITY_ASSET_CANONICAL_BYTES:
            valid = False
            asset_records.clear()
            return
        asset_records_size += len(encoded) + (1 if asset_records else 0)
        asset_records.append(encoded)

    asset_count = _consume_finalized_authority_records(projected, "assets", consume_asset)
    facts = facts_builder.finish()
    if asset_count > _MAX_SOURCE_AUTHORITY_ASSETS or facts is None:
        valid = False
    asset_material = (
        _canonical_record_material(header.id, header.job_id, "assets", asset_records)
        if valid else None
    )
    asset_records.clear()
    if asset_material is None:
        valid = False

    subject_work = _SubjectWorkBudget(header.id, header.job_id)
    if not subject_work.valid:
        valid = False
    subject_records: list[bytes] = []
    subject_records_size = 0
    empty_subject_material = _canonical_record_material(
        header.id, header.job_id, "subjects", (), use_v2=use_v2,
    )
    if empty_subject_material is None:
        valid = False
    secret_count = 0
    secret_ids: set[str] = set()
    protected_targets: list[tuple[str, int, int]] = []

    def consume_finding(finding: Finding) -> None:
        nonlocal valid, secret_count, subject_records_size
        if not valid:
            return
        is_secret = finding.category is Category.SECRET
        intervals = finding.source_protection_intervals if use_v2 else ()
        if type(intervals) is not tuple:
            valid = False
            return
        if facts is None:
            valid = False
            return
        target = _evidence_target(facts, finding) if is_secret or intervals else None
        if (is_secret or intervals) and target is None:
            valid = False
            return
        for interval in tuple.__iter__(intervals):
            if (
                type(interval) is not FindingSourceProtectionInterval
                or len(protected_targets) >= _MAX_V2_PROTECTED_INTERVALS
                or not hmac.compare_digest(interval.file_hash, finding.evidence.file_hash)
                or interval.codepoint_end > MAX_SOURCE_AUTHORITY_SCAN_BYTES
            ):
                valid = False
                return
            # The same unique URL/original-hash join admitted by V2 is retained,
            # rather than a Finding or interval model from the decoded record.
            if target is None:
                valid = False
                return
            protected_targets.append((target, interval.codepoint_start, interval.codepoint_end))
        if not is_secret:
            return
        secret_count += 1
        if secret_count > _MAX_SOURCE_AUTHORITY_SUBJECTS or not subject_work.admit(finding):
            valid = False
            return
        if use_v2:
            if not finding.id or finding.id in secret_ids or not _v2_secret_is_admitted(finding):
                valid = False
                return
            secret_ids.add(finding.id)
        elif (
            not finding.extracted_value
            or len(finding.extracted_value) > 65_536
            or _proof_premises(
                finding,
                raw_scalar_length=(
                    None if _finding_has_canonical_mask_state(finding)
                    else len(finding.extracted_value)
                ),
            )
            is None
        ):
            valid = False
            return
        encoded = _subject_record_bytes(finding, use_v2=use_v2)
        if encoded is None or empty_subject_material is None:
            valid = False
            subject_records.clear()
            return
        candidate_size = (
            len(empty_subject_material) + subject_records_size + len(encoded)
            + (1 if subject_records else 0)
        )
        if candidate_size > _MAX_SOURCE_AUTHORITY_SUBJECT_CANONICAL_BYTES:
            valid = False
            subject_records.clear()
            return
        subject_records_size += len(encoded) + (1 if subject_records else 0)
        subject_records.append(encoded)

    finding_count = _consume_finalized_authority_records(projected, "findings", consume_finding)
    if (
        finding_count > _MAX_SOURCE_AUTHORITY_FINDINGS
        or not valid
        or facts is None
        or asset_material is None
        or (not secret_count and (not use_v2 or not protected_targets))
    ):
        return None
    subject_material = _canonical_record_material(
        header.id, header.job_id, "subjects", subject_records, use_v2=use_v2,
    )
    if subject_material is None:
        return None
    return _CommittedAuthorityInputs(
        id=header.id,
        job_id=header.job_id,
        asset_count=asset_count,
        secret_count=secret_count,
        subject_material=subject_material,
        asset_material=asset_material,
        facts=facts,
        secret_finding_ids=tuple(sorted(secret_ids)),
        protected_targets=tuple(protected_targets),
    )


def _prepare_spooled_storage_authority(
    owned_snapshot: _OwnedStorageSnapshot,
    spool: ReportRecordSpool,
    *,
    source_reader: ReportSourceReader | None = None,
) -> tuple[
    _SpooledSanitizedReport,
    PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None,
]:
    """Preserve the existing owned spool path without generating masking material."""
    from bundleInspector.reporter.redaction import _sanitize_owned_storage_spool
    try:
        return _sanitize_owned_storage_spool(owned_snapshot, spool, source_reader=source_reader), None
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()


def _prepare_journal_storage_authority(
    source: CapturedJournalReport,
    sanitize: Callable[[], _FinalizedSpooledReport],
    *,
    source_reader: ReportSourceReader | None = None,
) -> tuple[
    _FinalizedSpooledReport,
    PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None,
]:
    """Validate captured journal ownership and finish its unmasked projection."""
    from bundleInspector.reporter.journal_input import CapturedFindingRows, CapturedJournalReport
    from bundleInspector.reporter.redaction import _FinalizedSpooledReport, _UnsafeModelProjection
    if type(source) is not CapturedJournalReport:
        raise _UnsafeModelProjection("journal preparation requires a native captured report")
    if type(source.header) is not Report or type(source.header.findings) is not list or source.header.findings:
        raise _UnsafeModelProjection("journal preparation requires an empty-findings header")
    if type(source.findings) is not CapturedFindingRows:
        raise _UnsafeModelProjection("journal preparation requires native captured finding rows")
    try:
        projected = sanitize()
        if type(projected) is not _FinalizedSpooledReport:
            raise _UnsafeModelProjection("journal preparation requires a finalized projection")
        projected.validate_completed()
        return projected, None
    finally:
        if type(source_reader) is ReportSourceReader:
            source_reader.clear_cache()


def _prepare_sanitized_source_redaction_authority(
    report: Report,
    *,
    recordwise_redaction: bool = False,
    source_reader: ReportSourceReader | None = None,
    _owned_snapshot: _OwnedStorageSnapshot | None = None,
) -> tuple[
    Report,
    PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None,
]:
    """Keep snapshot validation and report preparation; no masking authority is needed."""
    if _owned_snapshot is not None:
        from bundleInspector.reporter.redaction import _sanitize_owned_storage_snapshot
        return _sanitize_owned_storage_snapshot(_owned_snapshot, source_reader=source_reader), None
    return sanitize_report_copy(
        report, recordwise_redaction=recordwise_redaction, source_reader=source_reader,
    ), None


def prepare_source_redaction_authority(
    report: Report,
) -> PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None:
    """New reports retain original values and do not need masking authority."""
    return None


def _sign_prepared_source_redaction_authority_v2(
    prepared: _PreparedSourceRedactionAuthorityV2,
    report_head_key: bytes,
) -> SourceRedactionAuthorityV2 | None:
    if (
        prepared.secret_count != len(prepared.secret_finding_ids)
        or len(set(prepared.secret_finding_ids)) != prepared.secret_count
        or len(prepared.protected_intervals) > _MAX_V2_PROTECTED_INTERVALS
        or any(
            type(interval) is not _PreparedProtectedInterval
            for interval in prepared.protected_intervals
        )
    ):
        return None
    if prepared.reuse_existing:
        authority = prepared.existing_authority
        return (
            authority
            if authority is not None
            and _validate_v2_authority_material(
                authority,
                report_head_key,
                report_id=prepared.report_id,
                job_id=prepared.job_id,
                subject_material=prepared.subject_material,
                asset_material=prepared.asset_material,
                asset_sizes=dict(prepared.asset_sizes),
                secret_finding_ids=prepared.secret_finding_ids,
            )
            else None
        )
    if (
        prepared.existing_authority is not None
        or len(prepared.recipes) != prepared.secret_count
        or tuple(sorted(recipe.finding_id for recipe in prepared.recipes))
        != prepared.secret_finding_ids
    ):
        return None

    raw_by_value: dict[bytes, str] = {}
    try:
        for recipe in prepared.recipes:
            raw_text = recipe.raw.decode("utf-8", errors="strict")
            previous = raw_by_value.setdefault(recipe.raw, raw_text)
            if previous != raw_text:
                return None
        raw_values = tuple(sorted(raw_by_value.values()))
        pairs, _exact_masks, expanded_pattern_bytes = build_semantic_secret_candidates(
            (value, REDACTED) for value in raw_values
        )
    except (SecretPatternBudgetExceeded, UnicodeDecodeError, UnicodeEncodeError):
        return None
    if (
        len(raw_values) != prepared.raw_pattern_count
        or sum(len(raw) for raw in raw_by_value) != prepared.raw_pattern_bytes
        or len(pairs) != prepared.expanded_pattern_count
        or expanded_pattern_bytes != prepared.expanded_pattern_bytes
    ):
        return None

    authority_recipes: list[SourceRedactionRecipe] = []
    try:
        for recipe in prepared.recipes:
            segments = tuple(
                SourceRedactionRecipeSegment(
                    value_start=segment.value_start,
                    value_end=segment.value_end,
                    byte_start=segment.byte_start,
                    byte_end=segment.byte_end,
                    decode_mode=segment.decode_mode,
                )
                for segment in recipe.segments
            )
            pattern_authentication = _v2_pattern_authentication(
                report_head_key,
                report_id=prepared.report_id,
                job_id=prepared.job_id,
                raw=recipe.raw,
            )
            authority_recipes.append(
                SourceRedactionRecipe(
                    finding_id=recipe.finding_id,
                    content_hash=recipe.content_hash,
                    content_size=recipe.content_size,
                    segments=segments,
                    pattern_authentication=pattern_authentication,
                    authentication=_v2_recipe_authentication(
                        report_head_key,
                        report_id=prepared.report_id,
                        job_id=prepared.job_id,
                        finding_id=recipe.finding_id,
                        content_hash=recipe.content_hash,
                        content_size=recipe.content_size,
                        segments=segments,
                        pattern_authentication=pattern_authentication,
                        raw=recipe.raw,
                    ),
                )
            )
        authority_recipes.sort(
            key=lambda recipe: (
                recipe.pattern_authentication,
                recipe.finding_id,
                recipe.content_hash,
                recipe.content_size,
                tuple(
                    (
                        segment.value_start,
                        segment.value_end,
                        segment.byte_start,
                        segment.byte_end,
                        segment.decode_mode,
                    )
                    for segment in recipe.segments
                ),
            )
        )
        protected_intervals = tuple(
            SourceProtectedInterval(
                content_hash=interval.content_hash,
                content_size=interval.content_size,
                byte_start=interval.byte_start,
                byte_end=interval.byte_end,
            )
            for interval in prepared.protected_intervals
        )
        unsigned = SourceRedactionAuthorityV2(
            report_id=prepared.report_id,
            job_id=prepared.job_id,
            recipes=tuple(authority_recipes),
            protected_intervals=protected_intervals,
            raw_pattern_count=prepared.raw_pattern_count,
            raw_pattern_bytes=prepared.raw_pattern_bytes,
            expanded_pattern_count=prepared.expanded_pattern_count,
            expanded_pattern_bytes=prepared.expanded_pattern_bytes,
            secret_subject_commitment=_v2_subject_commitment_from_material(
                prepared.subject_material,
                report_head_key,
            ),
            asset_set_commitment=_v2_asset_commitment_from_material(
                prepared.asset_material,
                report_head_key,
            ),
            authentication="0" * 64,
        )
    except (TypeError, UnicodeError, ValidationError, ValueError):
        return None
    authentication = _v2_authority_authentication(unsigned, report_head_key)
    if authentication is None:
        return None
    authority = unsigned.model_copy(update={"authentication": authentication})
    return (
        authority
        if _validate_v2_authority_material(
            authority,
            report_head_key,
            report_id=prepared.report_id,
            job_id=prepared.job_id,
            subject_material=prepared.subject_material,
            asset_material=prepared.asset_material,
            asset_sizes=dict(prepared.asset_sizes),
            secret_finding_ids=prepared.secret_finding_ids,
        )
        else None
    )


def sign_prepared_source_redaction_authority(
    prepared: (PreparedSourceRedactionAuthority | _PreparedSourceRedactionAuthorityV2 | None),
    report_head_key: bytes,
) -> SourceRedactionAuthority | SourceRedactionAuthorityV2 | None:
    """Bind one prepared proof to the immutable report key without rescanning content."""
    if prepared is None:
        return None
    if isinstance(prepared, _PreparedSourceRedactionAuthorityV2):
        return _sign_prepared_source_redaction_authority_v2(
            prepared,
            report_head_key,
        )
    if not isinstance(prepared, PreparedSourceRedactionAuthority):
        return None
    if prepared.reuse_existing:
        authority = prepared.existing_authority
        return (
            authority
            if authority is not None
            and _validate_authority_material(
                authority,
                report_head_key,
                report_id=prepared.report_id,
                job_id=prepared.job_id,
                subject_material=prepared.subject_material,
                asset_material=prepared.asset_material,
                asset_sizes=dict(prepared.asset_sizes),
                secret_count=prepared.secret_count,
            )
            else None
        )

    authority_witnesses = [
        SourceSecretWitness(
            content_hash=witness.content_hash,
            content_size=witness.content_size,
            byte_start=witness.byte_start,
            byte_end=witness.byte_end,
            pattern_digest=_pattern_digest(
                report_head_key,
                content_hash=witness.content_hash,
                content_size=witness.content_size,
                byte_start=witness.byte_start,
                byte_end=witness.byte_end,
                raw=witness.raw,
            ),
        )
        for witness in prepared.witnesses
    ]
    authority_witnesses.sort(
        key=lambda witness: (
            witness.pattern_digest,
            witness.content_hash,
            witness.content_size,
            witness.byte_start,
            witness.byte_end,
        )
    )
    subject_commitment = _subject_commitment_from_material(
        prepared.subject_material,
        report_head_key,
    )
    asset_commitment = _asset_commitment_from_material(
        prepared.asset_material,
        report_head_key,
    )
    unsigned = SourceRedactionAuthority(
        report_id=prepared.report_id,
        job_id=prepared.job_id,
        witnesses=tuple(authority_witnesses),
        raw_pattern_count=prepared.raw_pattern_count,
        raw_pattern_bytes=prepared.raw_pattern_bytes,
        expanded_pattern_count=prepared.expanded_pattern_count,
        expanded_pattern_bytes=prepared.expanded_pattern_bytes,
        secret_subject_commitment=subject_commitment,
        asset_set_commitment=asset_commitment,
        authentication="0" * 64,
    )
    authentication = _authority_authentication(unsigned, report_head_key)
    if authentication is None:
        return None
    return unsigned.model_copy(update={"authentication": authentication})


def build_source_redaction_authority(
    report: Report,
    report_head_key: bytes,
) -> SourceRedactionAuthority | SourceRedactionAuthorityV2 | None:
    """Build and bind an authority for internal focused verification."""
    prepared = prepare_source_redaction_authority(report)
    return sign_prepared_source_redaction_authority(prepared, report_head_key)


def decode_report_with_source_redaction_authority(
    payload: bytes | str,
    *,
    report_head_key: bytes | None,
    authenticated: bool,
) -> Report:
    """Decode a report while isolating malformed or legacy authority from ordinary report data."""
    decoded: Any = json.loads(payload)
    if not isinstance(decoded, dict):
        return Report.model_validate(decoded)
    profile = decoded.pop(_REDACTION_PROFILE_FIELD, None)
    trusted_profile = (
        authenticated
        and report_head_key is not None
        and type(profile) is int
        and profile in {2, _REDACTION_PROFILE_VERSION}
    )
    claimed = decoded.pop("source_redaction_authority", None)
    report = Report.model_validate(decoded)
    if trusted_profile:
        _mark_authenticated_report_redaction_provenance(report)
    if not authenticated or report_head_key is None or claimed is None:
        report.source_redaction_authority = None
        return report
    try:
        authority = (
            SourceRedactionAuthorityV2.model_validate(claimed)
            if (
                type(claimed) is dict
                and type(claimed.get("version")) is int
                and claimed.get("version") == 2
            )
            else SourceRedactionAuthority.model_validate(claimed)
        )
    except (TypeError, ValidationError, ValueError):
        report.source_redaction_authority = None
        return report
    report.source_redaction_authority = authority
    if not validate_source_redaction_authority(report, report_head_key):
        report.source_redaction_authority = None
    return report


def _merged_source_intervals(
    intervals: Mapping[str, Sequence[tuple[int, int]]],
) -> Mapping[str, tuple[tuple[int, int], ...]]:
    merged_by_hash: dict[str, tuple[tuple[int, int], ...]] = {}
    for content_hash, candidates in intervals.items():
        merged: list[tuple[int, int]] = []
        for start, end in sorted(candidates):
            if not merged or start > merged[-1][1]:
                merged.append((start, end))
                continue
            previous_start, previous_end = merged[-1]
            merged[-1] = (previous_start, max(previous_end, end))
        merged_by_hash[content_hash] = tuple(merged)
    return MappingProxyType(merged_by_hash)


async def _recover_source_redaction_context_v2(
    report: Report,
    report_head_key: bytes,
    read_content: SourceContentReader,
) -> RecoveredSourceRedactionContext | None:
    if not validate_source_redaction_authority(report, report_head_key):
        return None
    authority = report.source_redaction_authority
    if type(authority) is not SourceRedactionAuthorityV2:
        return None
    facts = _asset_facts(report, require_content=False)
    if facts is None:
        return None

    loaded: dict[str, bytes] = {}
    loaded_total = 0
    segment_count = 0
    source_work = 0
    decoded_work = 0
    recovered_by_authentication: dict[str, tuple[bytes, str]] = {}
    intervals: dict[str, list[tuple[int, int]]] = {
        content_hash: [] for content_hash in facts.normalized_sizes
    }

    async def load_exact_content(content_hash: str, content_size: int) -> bytes | None:
        nonlocal loaded_total
        content = loaded.get(content_hash)
        if content is not None:
            return content if len(content) == content_size else None
        if content_size > MAX_SOURCE_AUTHORITY_SCAN_BYTES - loaded_total:
            return None
        try:
            candidate = await read_content(content_hash, content_size)
        except Exception:
            return None
        if (
            type(candidate) is not bytes
            or len(candidate) != content_size
            or hashlib.sha256(candidate).hexdigest() != content_hash
            or _line_starts(candidate) is None
        ):
            return None
        loaded[content_hash] = candidate
        loaded_total += len(candidate)
        return candidate

    protected_work = 0
    for protected in authority.protected_intervals:
        source_width = protected.byte_end - protected.byte_start
        if source_width <= 0 or source_width > _MAX_V2_PROTECTED_SOURCE_BYTES - protected_work:
            return None
        content = await load_exact_content(
            protected.content_hash,
            protected.content_size,
        )
        if (
            content is None
            or (protected.byte_start > 0 and content[protected.byte_start] & 0xC0 == 0x80)
            or (protected.byte_end < len(content) and content[protected.byte_end] & 0xC0 == 0x80)
        ):
            return None
        protected_work += source_width
        intervals.setdefault(protected.content_hash, []).append(
            (protected.byte_start, protected.byte_end)
        )

    for recipe in authority.recipes:
        content = await load_exact_content(recipe.content_hash, recipe.content_size)
        if content is None:
            return None

        decoded_parts: list[str] = []
        recipe_intervals: list[tuple[int, int]] = []
        for segment in recipe.segments:
            segment_count += 1
            source_width = segment.byte_end - segment.byte_start
            decoded_width = segment.value_end - segment.value_start
            if (
                segment_count > _MAX_V2_RECIPE_SEGMENTS
                or source_width > _MAX_V2_RECIPE_SOURCE_BYTES - source_work
                or decoded_width > _MAX_V2_RECIPE_DECODE_SCALARS - decoded_work
            ):
                return None
            source_work += source_width
            decoded_work += decoded_width
            decoded = _decode_v2_recipe_segment(content, segment)
            if decoded is None:
                return None
            decoded_parts.append(decoded)
            recipe_intervals.append((segment.byte_start, segment.byte_end))

        recovered_text = "".join(decoded_parts)
        try:
            recovered_raw = recovered_text.encode("utf-8")
        except UnicodeEncodeError:
            return None
        expected_pattern_authentication = _v2_pattern_authentication(
            report_head_key,
            report_id=authority.report_id,
            job_id=authority.job_id,
            raw=recovered_raw,
        )
        expected_recipe_authentication = _v2_recipe_authentication(
            report_head_key,
            report_id=authority.report_id,
            job_id=authority.job_id,
            finding_id=recipe.finding_id,
            content_hash=recipe.content_hash,
            content_size=recipe.content_size,
            segments=recipe.segments,
            pattern_authentication=recipe.pattern_authentication,
            raw=recovered_raw,
        )
        if not hmac.compare_digest(
            expected_pattern_authentication,
            recipe.pattern_authentication,
        ) or not hmac.compare_digest(
            expected_recipe_authentication,
            recipe.authentication,
        ):
            return None
        previous = recovered_by_authentication.setdefault(
            recipe.pattern_authentication,
            (recovered_raw, recovered_text),
        )
        if not hmac.compare_digest(previous[0], recovered_raw):
            return None
        intervals.setdefault(recipe.content_hash, []).extend(recipe_intervals)

    if len(recovered_by_authentication) != authority.raw_pattern_count:
        return None
    recovered_values = tuple(value[1] for value in recovered_by_authentication.values())
    if recovered_values:
        try:
            index = build_semantic_secret_index((value, REDACTED) for value in recovered_values)
        except SecretPatternBudgetExceeded:
            return None
        if not isinstance(index, _SecretReplacementIndex):
            return None
    else:
        index = _SecretReplacementIndex(())
    raw_pattern_bytes = sum(len(value[0]) for value in recovered_by_authentication.values())
    if (
        raw_pattern_bytes != authority.raw_pattern_bytes
        or len(index.pairs) != authority.expanded_pattern_count
        or index.pattern_bytes != authority.expanded_pattern_bytes
    ):
        return None
    return RecoveredSourceRedactionContext(
        replacements=index,
        protected_intervals_by_content_hash=_merged_source_intervals(intervals),
    )


async def recover_source_redaction_context(
    report: Report,
    report_head_key: bytes,
    read_content: SourceContentReader,
) -> RecoveredSourceRedactionContext | None:
    """Compatibility context: source disclosure no longer applies secret replacements."""
    return RecoveredSourceRedactionContext(
        replacements=_SecretReplacementIndex(()),
        protected_intervals_by_content_hash=MappingProxyType({}),
    )


async def recover_source_redaction_index(
    report: Report,
    report_head_key: bytes,
    read_content: SourceContentReader,
) -> _SecretReplacementIndex | None:
    return _SecretReplacementIndex(())
