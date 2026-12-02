"""Private, analysis-local coordinates for one authenticated eval source.

These records describe a qualified nested occurrence. They are deliberately not
StaticAtobCandidate objects: inner AST ranges must never enter outer range maps.
Only the current native public-analysis cache may expose a snapshot to consumers.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Literal

from bundleInspector.parser.eval_scope import (
    DirectEvalVarBindingAnalysis,
    _materialize_authenticated_eval_program,
)
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_SHA256_METADATA_KEY,
    AuthoritativeSourceCoordinateSpace,
    authoritative_ast_source_coordinate_space,
    slice_decoded_source_spans,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.models import DecodedSourceSpan, IntermediateRepresentation

EVAL_PROJECTION_CONTRACT_VERSION = 1
_LiteralKey = tuple[int, int, str]


class EvalProjectionWorkLimit(RuntimeError):
    """The shared parent projection budget has been exhausted."""


@dataclass(slots=True)
class EvalProjectionBudget:
    limit: int
    work: int = 0

    def charge(self, work: int = 1) -> None:
        self.work += work
        if self.work > self.limit:
            raise EvalProjectionWorkLimit


@dataclass(frozen=True, slots=True, eq=False)
class EvalNodeRef:
    """A node in one source region; its range is always an inner AST range."""

    _region: object = field(repr=False)
    ordinal: int
    ast_range: tuple[int, int]
    node_type: str


@dataclass(frozen=True, slots=True, eq=False)
class OuterLiteralSliceV1:
    literal_key: _LiteralKey = field(repr=False)
    value_range: tuple[int, int]


@dataclass(frozen=True, slots=True, eq=False)
class EvalSourceRegionV1:
    _identity: object = field(repr=False)
    _outer_call_node: dict[str, Any] = field(repr=False)
    outer_call_ast_range: tuple[int, int]
    outer_call_source_range: tuple[int, int]
    outer_ast_space: AuthoritativeSourceCoordinateSpace
    program_source: str = field(repr=False)
    source_spans: tuple[DecodedSourceSpan, ...] = field(repr=False)
    outer_literal_key: _LiteralKey = field(repr=False)
    _analysis: DirectEvalVarBindingAnalysis = field(repr=False)
    inner_ast_space: AuthoritativeSourceCoordinateSpace
    nodes: tuple[EvalNodeRef, ...] = field(repr=False)
    depth: Literal[1] = 1


@dataclass(frozen=True, slots=True, eq=False)
class EvalExecutionV1:
    _identity: object = field(repr=False)
    _region: object = field(repr=False)
    _caller_context: object = field(repr=False)
    eval_form: Literal["direct", "indirect"]
    strict: bool
    producer: Literal["public_static"] = "public_static"


@dataclass(frozen=True, slots=True, eq=False)
class EvalAtobProjectionV1:
    """Native producer fact, carrying no endpoint or raw-suppression grant."""

    region: EvalSourceRegionV1 = field(repr=False)
    execution: EvalExecutionV1 = field(repr=False)
    call: EvalNodeRef
    decoded_value: str = field(repr=False)
    encoded_value: str = field(repr=False)
    decoded_source_spans: tuple[DecodedSourceSpan, ...] = field(repr=False)
    outer_literal_slices: tuple[OuterLiteralSliceV1, ...] = field(repr=False)
    result_nodes: tuple[EvalNodeRef, ...] = field(repr=False)
    completion_node: EvalNodeRef | None = field(repr=False)
    source_file_hash: str = field(repr=False)
    line: int
    column: int
    source_start: int
    source_end: int


@dataclass(frozen=True, slots=True, eq=False)
class EvalProjectionSnapshot:
    _context: AnalysisContext = field(repr=False)
    _outer_ast: dict[str, Any] = field(repr=False)
    _source: str = field(repr=False)
    _file_hash: str = field(repr=False)
    _cache_key: object = field(repr=False)
    regions: tuple[EvalSourceRegionV1, ...] = field(repr=False)
    executions: tuple[EvalExecutionV1, ...] = field(repr=False)
    projections: tuple[EvalAtobProjectionV1, ...] = field(repr=False)
    work: int
    limit: int


@dataclass(frozen=True, slots=True, eq=False)
class _EvalProjectionRegistration:
    analysis: object = field(repr=False)
    snapshot: EvalProjectionSnapshot = field(repr=False)


def _register_eval_snapshot(
    context: AnalysisContext, analysis: object, snapshot: EvalProjectionSnapshot | None,
) -> None:
    if snapshot is None:
        context.__dict__.pop("_eval_projection_registration", None)
    else:
        context.__dict__["_eval_projection_registration"] = _EvalProjectionRegistration(
            analysis, snapshot,
        )


def _complete_spans(
    spans: tuple[DecodedSourceSpan, ...], value: str, source_length: int,
) -> bool:
    cursor = 0
    for span in spans:
        if (
            type(span) is not DecodedSourceSpan
            or span.value_start != cursor
            or span.value_end > len(value)
            or span.source_end > source_length
        ):
            return False
        cursor = span.value_end
    return cursor == len(value)


def _make_eval_source_region(
    *,
    analysis: DirectEvalVarBindingAnalysis,
    program_source: str,
    source_spans: tuple[DecodedSourceSpan, ...],
    original_source: str,
    outer_literal_key: _LiteralKey,
    outer_call_node: dict[str, Any],
    outer_call_ast_range: tuple[int, int],
    outer_call_source_range: tuple[int, int],
    outer_ast_space: AuthoritativeSourceCoordinateSpace,
    budget: EvalProjectionBudget,
) -> tuple[EvalSourceRegionV1, dict[str, Any], dict[int, EvalNodeRef]] | None:
    """Materialize existing authenticated syntax once, without granting execution."""
    budget.charge(1 + len(program_source) // 64 + len(source_spans))
    if (
        type(analysis) is not DirectEvalVarBindingAnalysis
        or not program_source
        or outer_literal_key[2] != program_source
        or not _complete_spans(source_spans, program_source, len(original_source))
    ):
        return None
    program = _materialize_authenticated_eval_program(analysis)
    if program is None:
        return None
    coordinate_space = authoritative_ast_source_coordinate_space(program)
    if coordinate_space is None or program.get(AST_SOURCE_SHA256_METADATA_KEY) != hashlib.sha256(
        program_source.encode("utf-8", errors="surrogatepass")
    ).hexdigest():
        return None
    region_identity = object()
    nodes: list[EvalNodeRef] = []
    by_identity: dict[int, EvalNodeRef] = {}
    stack: list[Any] = [program]
    while stack:
        value = stack.pop()
        budget.charge()
        if type(value) is list:
            stack.extend(reversed(value))
        elif type(value) is dict:
            node_type = value.get("type")
            if type(node_type) is str:
                ast_range = value.get("range")
                if not (
                    type(ast_range) is list and len(ast_range) == 2
                    and all(type(offset) is int for offset in ast_range)
                    and 0 <= ast_range[0] <= ast_range[1]
                ):
                    return None
                reference = EvalNodeRef(
                    region_identity, len(nodes), (ast_range[0], ast_range[1]), node_type,
                )
                nodes.append(reference)
                by_identity[id(value)] = reference
            stack.extend(reversed(list(value.values())))
    region = EvalSourceRegionV1(
        region_identity, outer_call_node, outer_call_ast_range, outer_call_source_range,
        outer_ast_space, program_source, source_spans, outer_literal_key, analysis,
        coordinate_space, tuple(nodes),
    )
    return region, program, by_identity


def _materialize_eval_region(
    region: EvalSourceRegionV1, budget: EvalProjectionBudget,
) -> tuple[dict[str, Any], dict[int, EvalNodeRef]] | None:
    """Replay authenticated syntax with the existing region's exact node refs.

    The caller must first establish native snapshot membership for ``region``.
    This rematerialization binds syntax and source; it grants no execution proof.
    """
    if (
        type(region) is not EvalSourceRegionV1
        or type(region._analysis) is not DirectEvalVarBindingAnalysis
        or type(region.program_source) is not str or type(region.nodes) is not tuple
        or type(region.outer_literal_key) is not tuple or len(region.outer_literal_key) != 3
        or region.outer_literal_key[2] != region.program_source
    ):
        return None
    budget.charge(1 + len(region.program_source) // 64 + len(region.nodes))
    program = _materialize_authenticated_eval_program(region._analysis)
    if (
        program is None
        or authoritative_ast_source_coordinate_space(program) != region.inner_ast_space
        or program.get(AST_SOURCE_SHA256_METADATA_KEY) != hashlib.sha256(
            region.program_source.encode("utf-8", errors="surrogatepass"),
        ).hexdigest()
    ):
        return None
    by_identity: dict[int, EvalNodeRef] = {}
    ordinal = 0
    stack: list[Any] = [program]
    while stack:
        value = stack.pop()
        budget.charge()
        if type(value) is list:
            stack.extend(reversed(value))
        elif type(value) is dict:
            node_type = value.get("type")
            if type(node_type) is str:
                if ordinal >= len(region.nodes):
                    return None
                reference = region.nodes[ordinal]
                ast_range = value.get("range")
                if (
                    type(reference) is not EvalNodeRef or reference._region is not region._identity
                    or reference.ordinal != ordinal or reference.node_type != node_type
                    or type(ast_range) is not list or len(ast_range) != 2
                    or any(type(offset) is not int for offset in ast_range)
                    or reference.ast_range != (ast_range[0], ast_range[1])
                ):
                    return None
                by_identity[id(value)] = reference
                ordinal += 1
            stack.extend(reversed(list(value.values())))
    if ordinal != len(region.nodes):
        return None
    return program, by_identity


def _compose_eval_encoded_source_spans(
    region: EvalSourceRegionV1,
    encoded_value: str,
    inner_spans: tuple[DecodedSourceSpan, ...],
    *,
    original_source_length: int,
    budget: EvalProjectionBudget,
) -> tuple[tuple[DecodedSourceSpan, ...], tuple[OuterLiteralSliceV1, ...]] | None:
    """Compose two lexical decodes in code-point coordinates, preserving slices."""
    if not _complete_spans(inner_spans, encoded_value, len(region.program_source)):
        return None
    composed: list[DecodedSourceSpan] = []
    slices: list[OuterLiteralSliceV1] = []
    for inner in inner_spans:
        budget.charge(1 + len(region.source_spans))
        outer = slice_decoded_source_spans(
            region.source_spans, inner.source_start, inner.source_end,
        )
        if (
            not outer or outer[0].value_start != inner.source_start
            or outer[-1].value_end != inner.source_end
            or any(
                left.value_end != right.value_start
                for left, right in zip(outer, outer[1:], strict=False)
            )
        ):
            return None
        slices.append(OuterLiteralSliceV1(
            region.outer_literal_key, (inner.source_start, inner.source_end),
        ))
        if inner.kind != "identity" or (
            inner.value_end - inner.value_start != inner.source_end - inner.source_start
        ):
            # The existing wire span recipe decodes one lexical layer. An
            # inner escape would need a different, explicitly versioned recipe.
            return None
        for span in outer:
            composed.append(DecodedSourceSpan(
                value_start=inner.value_start + span.value_start - inner.source_start,
                value_end=inner.value_start + span.value_end - inner.source_start,
                source_start=span.source_start,
                source_end=span.source_end,
                kind=span.kind,
                mode=span.mode,
            ))
    result = tuple(composed)
    if not _complete_spans(result, encoded_value, original_source_length):
        return None
    return result, tuple(slices)


def _registered_eval_snapshot(
    analysis: object,
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> EvalProjectionSnapshot | None:
    """Read only the snapshot on the already revalidated native analysis object.

    The caller must first call public_static_analysis, which owns source/AST
    authentication. This check reuses that same cache identity rather than
    introducing a second source-authority system.
    """
    snapshot = getattr(analysis, "_eval_projection_snapshot", None)
    cache = context.__dict__.get("_public_static_analysis_cache")
    registration = context.__dict__.get("_eval_projection_registration")
    if (
        type(snapshot) is not EvalProjectionSnapshot
        or type(registration) is not _EvalProjectionRegistration
        or registration.analysis is not analysis or registration.snapshot is not snapshot
        or type(cache) is not tuple or len(cache) != 2
        or cache[1] is not analysis or cache[0] != snapshot._cache_key
        or snapshot._context is not context or snapshot._outer_ast is not ir.raw_ast
        or snapshot._source is not context.source_content
        or snapshot._file_hash != ir.file_hash or context.file_hash != ir.file_hash
    ):
        return None
    return snapshot


def _snapshot_has_projection(
    snapshot: EvalProjectionSnapshot, projection: EvalAtobProjectionV1,
) -> bool:
    return (
        type(projection) is EvalAtobProjectionV1
        and any(value is projection for value in snapshot.projections)
        and any(value is projection.region for value in snapshot.regions)
        and any(value is projection.execution for value in snapshot.executions)
        and projection.execution._region is projection.region._identity
        and projection.call._region is projection.region._identity
        and any(value is projection.call for value in projection.region.nodes)
    )
