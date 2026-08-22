"""Process-local structured endpoint template IR.

This module is a bounded structure consumer, not a parser or string evaluator.  Callers provide
parser-owned template nodes and the existing endpoint resolver's per-expression observations.
The IR is deliberately not a report/storage wire: literal and resolved values stay process-local
and are excluded from repr output.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Final, Literal, TypeAlias

MAX_ENDPOINT_TEMPLATE_SEGMENTS: Final = 17
MAX_ENDPOINT_SEGMENT_SCALARS: Final = 2_048
MAX_ENDPOINT_EXACT_SCALARS: Final = 8_192
MAX_ENDPOINT_BINDING_SCALARS: Final = 192
MAX_ENDPOINT_DISPLAY_SCALARS: Final = 96

_METHOD = re.compile(r"(?:UNKNOWN|[A-Z][A-Z0-9-]{0,31})\Z")
_BINDING = re.compile(r"(?:lexical:[^\r\n]{1,184}|ast-range:[0-9]+:[0-9]+)\Z")


class EndpointIrBuildStatus(str, Enum):
    AVAILABLE = "available"
    CONFLICT = "conflict"
    UNAVAILABLE = "unavailable"


class EndpointTemplateResolutionState(str, Enum):
    EXACT = "exact"
    PARTIAL = "partial"


class EndpointHoleResolutionState(str, Enum):
    RESOLVED = "resolved"
    UNRESOLVED = "unresolved"
    BLOCKED = "blocked"
    BUDGET_EXHAUSTED = "budget_exhausted"


class EndpointIrFailureReason(str, Enum):
    MALFORMED_TEMPLATE = "malformed_template"
    SEGMENT_LIMIT_EXCEEDED = "segment_limit_exceeded"
    RESOLVER_UNAVAILABLE = "resolver_unavailable"


@dataclass(frozen=True, slots=True)
class EndpointSourceSpan:
    start: int
    end: int

    def __post_init__(self) -> None:
        if type(self.start) is not int or type(self.end) is not int or self.start < 0:
            raise TypeError("endpoint_source_span_must_use_non_negative_int_offsets")
        if self.end <= self.start:
            raise ValueError("endpoint_source_span_must_be_non_empty")


@dataclass(frozen=True, slots=True)
class EndpointExpressionResolution:
    state: EndpointHoleResolutionState
    value: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.state, EndpointHoleResolutionState):
            raise TypeError("endpoint_expression_resolution_state_must_be_closed")
        if self.state is EndpointHoleResolutionState.RESOLVED:
            if type(self.value) is not str:
                raise TypeError("resolved_endpoint_expression_requires_string_value")
        elif self.value is not None:
            raise ValueError("non_resolved_endpoint_expression_must_discard_value")


@dataclass(frozen=True, slots=True)
class LiteralSegment:
    segment_id: str
    source_span: EndpointSourceSpan
    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not self.segment_id.startswith("literal-"):
            raise ValueError("literal_segment_id_invalid")
        if type(self.value) is not str:
            raise TypeError("literal_segment_value_must_be_string")
        if len(self.value) > MAX_ENDPOINT_SEGMENT_SCALARS:
            raise ValueError("literal_segment_value_limit_exceeded")


@dataclass(frozen=True, slots=True)
class HoleSegment:
    hole_id: str
    display_name: str
    binding_id: str
    source_span: EndpointSourceSpan
    resolution_state: EndpointHoleResolutionState
    resolved_value: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if re.fullmatch(r"hole-[1-9][0-9]*", self.hole_id) is None:
            raise ValueError("endpoint_hole_id_invalid")
        if (
            type(self.display_name) is not str
            or not self.display_name.startswith("${")
            or not self.display_name.endswith("}")
            or len(self.display_name) > MAX_ENDPOINT_DISPLAY_SCALARS
        ):
            raise ValueError("endpoint_hole_display_name_invalid")
        if (
            type(self.binding_id) is not str
            or len(self.binding_id) > MAX_ENDPOINT_BINDING_SCALARS
            or _BINDING.fullmatch(self.binding_id) is None
        ):
            raise ValueError("endpoint_hole_binding_id_invalid")
        if self.resolution_state is EndpointHoleResolutionState.RESOLVED:
            if type(self.resolved_value) is not str:
                raise TypeError("resolved_endpoint_hole_requires_string_value")
            if len(self.resolved_value) > MAX_ENDPOINT_SEGMENT_SCALARS:
                raise ValueError("resolved_endpoint_hole_value_limit_exceeded")
        elif self.resolved_value is not None:
            raise ValueError("unresolved_endpoint_hole_must_discard_value")


EndpointTemplateSegment: TypeAlias = LiteralSegment | HoleSegment


@dataclass(frozen=True, slots=True)
class EndpointProvenanceEdge:
    segment_id: str
    source_span: EndpointSourceSpan
    source_kind: Literal["template_quasi", "template_expression"]
    resolution_state: Literal["literal", "resolved", "unresolved"]


@dataclass(frozen=True, slots=True)
class StructuredEndpointTemplateIr:
    expression_span: EndpointSourceSpan
    template_segments: tuple[EndpointTemplateSegment, ...]
    method_state: str
    resolution_state: EndpointTemplateResolutionState
    provenance_edges: tuple[EndpointProvenanceEdge, ...]
    exact_value: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if type(self.method_state) is not str or _METHOD.fullmatch(self.method_state) is None:
            raise ValueError("endpoint_ir_method_state_invalid")
        if not self.template_segments or len(self.template_segments) > MAX_ENDPOINT_TEMPLATE_SEGMENTS:
            raise ValueError("endpoint_ir_segment_count_invalid")
        if len(self.provenance_edges) != len(self.template_segments):
            raise ValueError("endpoint_ir_provenance_coverage_incomplete")
        if tuple(edge.segment_id for edge in self.provenance_edges) != tuple(
            segment.segment_id if isinstance(segment, LiteralSegment) else segment.hole_id
            for segment in self.template_segments
        ):
            raise ValueError("endpoint_ir_provenance_order_mismatch")
        if any(
            segment.source_span.start < self.expression_span.start
            or segment.source_span.end > self.expression_span.end
            for segment in self.template_segments
        ):
            raise ValueError("endpoint_ir_segment_outside_expression")
        if self.resolution_state is EndpointTemplateResolutionState.EXACT:
            if type(self.exact_value) is not str:
                raise TypeError("exact_endpoint_ir_requires_exact_value")
        elif self.exact_value is not None:
            raise ValueError("partial_endpoint_ir_must_not_claim_exact_value")


@dataclass(frozen=True, slots=True)
class EndpointTemplateIrTelemetry:
    status: EndpointIrBuildStatus
    failure_reason: EndpointIrFailureReason | None
    structured_output_count: Literal[0, 1]
    exact_derived_output_count: Literal[0, 1]
    legacy_unchanged: Literal[True] = True
    production_wired: Literal[False] = False
    report_payload_mutated: Literal[False] = False

    def __post_init__(self) -> None:
        if self.status is EndpointIrBuildStatus.AVAILABLE:
            if self.failure_reason is not None or self.structured_output_count != 1:
                raise ValueError("available_endpoint_ir_telemetry_inconsistent")
        elif (
            self.failure_reason is None
            or self.structured_output_count != 0
            or self.exact_derived_output_count != 0
        ):
            raise ValueError("failed_endpoint_ir_telemetry_inconsistent")


@dataclass(frozen=True, slots=True)
class EndpointTemplateIrBuildResult:
    ir: StructuredEndpointTemplateIr | None
    telemetry: EndpointTemplateIrTelemetry

    def __post_init__(self) -> None:
        if self.telemetry.status is EndpointIrBuildStatus.AVAILABLE:
            if self.ir is None:
                raise ValueError("available_endpoint_ir_result_requires_ir")
            expected_exact_count = (
                1 if self.ir.resolution_state is EndpointTemplateResolutionState.EXACT else 0
            )
            if self.telemetry.exact_derived_output_count != expected_exact_count:
                raise ValueError("endpoint_ir_exact_output_count_mismatch")
        elif self.ir is not None:
            raise ValueError("failed_endpoint_ir_result_must_discard_ir")


ResolveEndpointExpression = Callable[[Mapping[str, Any]], EndpointExpressionResolution]
DescribeEndpointExpression = Callable[[Mapping[str, Any]], str]
BindEndpointExpression = Callable[[Mapping[str, Any], EndpointSourceSpan], str]


class _TemplateConflict(Exception):
    pass


class _TemplateLimit(Exception):
    pass


class _ResolverUnavailable(Exception):
    pass


def _span(node: Mapping[str, Any]) -> EndpointSourceSpan:
    raw_range = node.get("range")
    if (
        not isinstance(raw_range, (list, tuple))
        or len(raw_range) != 2
        or type(raw_range[0]) is not int
        or type(raw_range[1]) is not int
    ):
        raise _TemplateConflict
    try:
        return EndpointSourceSpan(raw_range[0], raw_range[1])
    except (TypeError, ValueError) as error:
        raise _TemplateConflict from error


def _failed(
    status: EndpointIrBuildStatus,
    reason: EndpointIrFailureReason,
) -> EndpointTemplateIrBuildResult:
    return EndpointTemplateIrBuildResult(
        ir=None,
        telemetry=EndpointTemplateIrTelemetry(
            status=status,
            failure_reason=reason,
            structured_output_count=0,
            exact_derived_output_count=0,
        ),
    )


def build_structured_endpoint_template_ir(
    *,
    template_node: Mapping[str, Any],
    method_state: str,
    resolve_expression: ResolveEndpointExpression,
    describe_expression: DescribeEndpointExpression,
    bind_expression: BindEndpointExpression,
) -> EndpointTemplateIrBuildResult:
    """Preserve one parser-owned template as bounded literal/hole segments."""

    try:
        if template_node.get("type") != "TemplateLiteral":
            raise _TemplateConflict
        expression_span = _span(template_node)
        raw_quasis = template_node.get("quasis")
        raw_expressions = template_node.get("expressions")
        if not isinstance(raw_quasis, list) or not isinstance(raw_expressions, list):
            raise _TemplateConflict
        if len(raw_quasis) != len(raw_expressions) + 1:
            raise _TemplateConflict
        segment_count = len(raw_quasis) + len(raw_expressions)
        if segment_count == 0 or segment_count > MAX_ENDPOINT_TEMPLATE_SEGMENTS:
            raise _TemplateLimit

        segments: list[EndpointTemplateSegment] = []
        edges: list[EndpointProvenanceEdge] = []
        exact_parts: list[str] = []
        exact = True
        for index, raw_quasi in enumerate(raw_quasis):
            if not isinstance(raw_quasi, Mapping):
                raise _TemplateConflict
            raw_value = raw_quasi.get("value")
            cooked = raw_value.get("cooked") if isinstance(raw_value, Mapping) else None
            if type(cooked) is not str:
                raise _TemplateConflict
            if len(cooked) > MAX_ENDPOINT_SEGMENT_SCALARS:
                raise _TemplateLimit
            literal_span = _span(raw_quasi)
            literal_id = f"literal-{index + 1}"
            literal = LiteralSegment(literal_id, literal_span, cooked)
            segments.append(literal)
            edges.append(
                EndpointProvenanceEdge(
                    segment_id=literal_id,
                    source_span=literal_span,
                    source_kind="template_quasi",
                    resolution_state="literal",
                )
            )
            exact_parts.append(cooked)
            if index >= len(raw_expressions):
                continue

            expression = raw_expressions[index]
            if not isinstance(expression, Mapping):
                raise _TemplateConflict
            hole_span = _span(expression)
            try:
                resolution = resolve_expression(expression)
            except Exception as error:
                raise _ResolverUnavailable from error
            if type(resolution) is not EndpointExpressionResolution:
                raise _ResolverUnavailable
            if resolution.state in {
                EndpointHoleResolutionState.BLOCKED,
                EndpointHoleResolutionState.BUDGET_EXHAUSTED,
            }:
                raise _ResolverUnavailable
            display_name = describe_expression(expression)
            binding_id = bind_expression(expression, hole_span)
            hole = HoleSegment(
                hole_id=f"hole-{index + 1}",
                display_name=display_name,
                binding_id=binding_id,
                source_span=hole_span,
                resolution_state=resolution.state,
                resolved_value=resolution.value,
            )
            segments.append(hole)
            edge_state: Literal["resolved", "unresolved"] = (
                "resolved"
                if resolution.state is EndpointHoleResolutionState.RESOLVED
                else "unresolved"
            )
            edges.append(
                EndpointProvenanceEdge(
                    segment_id=hole.hole_id,
                    source_span=hole_span,
                    source_kind="template_expression",
                    resolution_state=edge_state,
                )
            )
            if resolution.state is EndpointHoleResolutionState.RESOLVED:
                exact_parts.append(resolution.value or "")
            else:
                exact = False

        exact_value = "".join(exact_parts) if exact else None
        if exact_value is not None and len(exact_value) > MAX_ENDPOINT_EXACT_SCALARS:
            raise _TemplateLimit
        resolution_state = (
            EndpointTemplateResolutionState.EXACT
            if exact
            else EndpointTemplateResolutionState.PARTIAL
        )
        ir = StructuredEndpointTemplateIr(
            expression_span=expression_span,
            template_segments=tuple(segments),
            method_state=method_state,
            resolution_state=resolution_state,
            provenance_edges=tuple(edges),
            exact_value=exact_value,
        )
        return EndpointTemplateIrBuildResult(
            ir=ir,
            telemetry=EndpointTemplateIrTelemetry(
                status=EndpointIrBuildStatus.AVAILABLE,
                failure_reason=None,
                structured_output_count=1,
                exact_derived_output_count=1 if exact else 0,
            ),
        )
    except _TemplateConflict:
        return _failed(EndpointIrBuildStatus.CONFLICT, EndpointIrFailureReason.MALFORMED_TEMPLATE)
    except _TemplateLimit:
        return _failed(
            EndpointIrBuildStatus.UNAVAILABLE,
            EndpointIrFailureReason.SEGMENT_LIMIT_EXCEEDED,
        )
    except (TypeError, ValueError):
        return _failed(EndpointIrBuildStatus.CONFLICT, EndpointIrFailureReason.MALFORMED_TEMPLATE)
    except _ResolverUnavailable:
        return _failed(
            EndpointIrBuildStatus.UNAVAILABLE,
            EndpointIrFailureReason.RESOLVER_UNAVAILABLE,
        )
