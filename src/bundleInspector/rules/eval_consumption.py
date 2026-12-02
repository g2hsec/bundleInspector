"""Private native result receipts for one engine analysis of qualified eval facts.

Registration records a proof established by the native producer/endpoint adapter;
it does not establish JavaScript execution authority from a value or source range.
Nothing in this module is a report, cache, worker, or metadata wire format.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, cast

from bundleInspector.reporter.redaction import redact_text, redact_url_query_values
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.eval_projection import (
    EvalAtobProjectionV1,
    EvalNodeRef,
    EvalProjectionSnapshot,
    OuterLiteralSliceV1,
    _registered_eval_snapshot,
    _snapshot_has_projection,
)
from bundleInspector.storage.models import (
    Category,
    DecodedSourceSpan,
    Evidence,
    Finding,
    IntermediateRepresentation,
)

if TYPE_CHECKING:
    from bundleInspector.rules.semantic_evidence import TrustedEndpointFindingAuthority

MAX_EVAL_CONSUMPTION_ENTRIES = 4_096
MAX_EVAL_CONSUMPTION_WORK = 65_536
_REGISTRY_ATTRIBUTE = "_native_eval_consumption_registry"
_INVALID = object()


@dataclass(frozen=True, slots=True, eq=False)
class EvalEndpointExecutionV1:
    """A native endpoint adapter's invocation, never a public-source grant."""

    _registry: object = field(repr=False)
    _snapshot: EvalProjectionSnapshot = field(repr=False)
    _detector: BaseRule = field(repr=False)
    _region: object = field(repr=False)
    _caller_context: object = field(repr=False)
    eval_form: Literal["direct", "indirect"]
    strict: bool


@dataclass(frozen=True, slots=True, eq=False)
class EvalConsumptionReceiptV1:
    execution: EvalEndpointExecutionV1 = field(repr=False)
    projection: EvalAtobProjectionV1 = field(repr=False)
    result_ref: RuleResult = field(repr=False)
    operand: EvalNodeRef | dict[str, Any] = field(repr=False)
    consumer: EvalNodeRef | dict[str, Any] = field(repr=False)
    decoded_value: str = field(repr=False)
    input_spans: tuple[DecodedSourceSpan, ...] = field(repr=False)
    input_slices: tuple[OuterLiteralSliceV1, ...] = field(repr=False)
    _result_projection: object = field(repr=False)
    consumer_kind: Literal["fetch"] = "fetch"


@dataclass(frozen=True, slots=True, eq=False)
class EvalEndpointFindingV1:
    receipt: EvalConsumptionReceiptV1 = field(repr=False)
    finding: Finding = field(repr=False)
    authority: TrustedEndpointFindingAuthority = field(repr=False)


@dataclass(frozen=True, slots=True, eq=False)
class _EvalSecretResult:
    snapshot: EvalProjectionSnapshot = field(repr=False)
    projection: EvalAtobProjectionV1 = field(repr=False)
    result_ref: RuleResult = field(repr=False)
    match_start: int
    match_end: int
    result_projection: object = field(repr=False)


@dataclass(frozen=True, slots=True, eq=False)
class EvalSecretFindingV1:
    projection: EvalAtobProjectionV1 = field(repr=False)
    finding: Finding = field(repr=False)
    match_start: int
    match_end: int
    _snapshot: EvalProjectionSnapshot = field(repr=False)
    _finding_projection: object = field(repr=False)


@dataclass(slots=True, eq=False)
class _EvalConsumptionRegistry:
    context: AnalysisContext = field(repr=False)
    ir: IntermediateRepresentation = field(repr=False)
    source: str = field(repr=False)
    outer_ast: object = field(repr=False)
    file_hash: str = field(repr=False)
    file_url: str = field(repr=False)
    active: bool = True
    exhausted: bool = False
    entries: int = 0
    work: int = 0
    executions: dict[int, EvalEndpointExecutionV1] = field(default_factory=dict, repr=False)
    pending_endpoints: dict[int, list[EvalConsumptionReceiptV1]] = field(default_factory=dict, repr=False)
    pending_secrets: dict[int, _EvalSecretResult] = field(default_factory=dict, repr=False)
    ambiguous_secret_results: dict[int, RuleResult] = field(default_factory=dict, repr=False)
    endpoint_findings: list[EvalEndpointFindingV1] = field(default_factory=list, repr=False)
    secret_findings: list[EvalSecretFindingV1] = field(default_factory=list, repr=False)
    outer_nodes: dict[int, dict[str, Any]] | None = field(default=None, repr=False)

    def spend(self, work: int = 1, *, entry: bool = False) -> bool:
        self.work += work
        self.entries += int(entry)
        if (
            self.exhausted or self.work > MAX_EVAL_CONSUMPTION_WORK
            or self.entries > MAX_EVAL_CONSUMPTION_ENTRIES
        ):
            if not self.exhausted:
                self.exhausted = True
                event = {
                    "component": "static_eval_scope",
                    "reason": "eval_consumption_work_limit",
                    "partial_results": True,
                }
                events = self.context.metadata.setdefault("analysis_incomplete", [])
                if isinstance(events, list) and event not in events:
                    events.append(event)
            return False
        return True

    def close(self) -> None:
        self.active = False
        self.executions.clear()
        self.pending_endpoints.clear()
        self.pending_secrets.clear()
        self.ambiguous_secret_results.clear()
        self.endpoint_findings.clear()
        self.secret_findings.clear()
        self.outer_nodes = None


@contextmanager
def eval_consumption_scope(
    ir: IntermediateRepresentation, context: AnalysisContext,
) -> Iterator[None]:
    """Expire every receipt on return, failure, cancellation, or context reuse."""
    previous = context.__dict__.get(_REGISTRY_ATTRIBUTE)
    if type(previous) is _EvalConsumptionRegistry:
        previous.close()
    registry = _EvalConsumptionRegistry(
        context, ir, context.source_content, ir.raw_ast, ir.file_hash, ir.file_url,
    )
    context.__dict__[_REGISTRY_ATTRIBUTE] = registry
    try:
        yield
    finally:
        registry.close()
        if context.__dict__.get(_REGISTRY_ATTRIBUTE) is registry:
            context.__dict__.pop(_REGISTRY_ATTRIBUTE, None)


def _registry(
    ir: IntermediateRepresentation, context: AnalysisContext,
) -> _EvalConsumptionRegistry | None:
    registry = context.__dict__.get(_REGISTRY_ATTRIBUTE)
    if (
        type(registry) is not _EvalConsumptionRegistry or not registry.active or registry.exhausted
        or registry.context is not context or registry.ir is not ir
        or registry.source is not context.source_content or registry.outer_ast is not ir.raw_ast
        or registry.file_hash != ir.file_hash or context.file_hash != ir.file_hash
        or registry.file_url != ir.file_url or context.file_url != ir.file_url
    ):
        return None
    return registry


def _snapshot(ir: IntermediateRepresentation, context: AnalysisContext) -> EvalProjectionSnapshot | None:
    cache = context.__dict__.get("_public_static_analysis_cache")
    return (
        _registered_eval_snapshot(cache[1], ir, context)
        if type(cache) is tuple and len(cache) == 2 else None
    )


def _native_projection(value: object, registry: _EvalConsumptionRegistry, depth: int = 0) -> object:
    """Snapshot bounded native metadata without invoking extension hooks."""
    if not registry.spend() or depth > 16:
        return _INVALID
    if value is None or type(value) in {bool, int, str}:
        return value
    if type(value) is float:
        return (float, value.hex())
    if type(value) in {list, tuple}:
        sequence = cast(list[object] | tuple[object, ...], value)
        if not registry.spend(len(sequence)):
            return _INVALID
        projected = tuple(_native_projection(item, registry, depth + 1) for item in sequence)
        return _INVALID if any(item is _INVALID for item in projected) else (type(value), projected)
    if type(value) is dict:
        if not registry.spend(len(value)) or any(type(key) is not str for key in value):
            return _INVALID
        projected_items = tuple(
            (key, _native_projection(value[key], registry, depth + 1)) for key in sorted(value)
        )
        return _INVALID if any(item is _INVALID for _, item in projected_items) else projected_items
    return _INVALID


def _result_projection(result: RuleResult, registry: _EvalConsumptionRegistry) -> object:
    if type(result) is not RuleResult:
        return _INVALID
    metadata = _native_projection(result.metadata, registry)
    tags = _native_projection(result.tags, registry)
    if metadata is _INVALID or tags is _INVALID:
        return _INVALID
    return (
        result.rule_id, result.category, result.severity, result.confidence,
        result.extracted_value, result.value_type, result.line, result.column,
        result.ast_node_type, tags, metadata,
    )


def _secret_finding_projection(finding: Finding, registry: _EvalConsumptionRegistry) -> object:
    if type(finding) is not Finding or type(finding.evidence) is not Evidence:
        return _INVALID
    metadata = _native_projection(finding.metadata, registry)
    tags = _native_projection(finding.tags, registry)
    if metadata is _INVALID or tags is _INVALID:
        return _INVALID
    evidence = finding.evidence
    return (
        finding.id, finding.rule_id, finding.category, finding.value_type, finding.extracted_value,
        evidence.file_url, evidence.file_hash, evidence.line, evidence.column,
        evidence.ast_node_type, tags, metadata,
    )


def _admitted_projection(
    registry: _EvalConsumptionRegistry, snapshot: EvalProjectionSnapshot | None,
    projection: EvalAtobProjectionV1,
) -> bool:
    return bool(
        snapshot is not None
        and registry.spend(len(snapshot.projections) + len(snapshot.regions) + len(snapshot.executions))
        and type(projection) is EvalAtobProjectionV1
        and registry.spend(len(projection.region.nodes))
        and _snapshot_has_projection(snapshot, projection)
        and projection.source_file_hash == registry.file_hash
    )


def register_eval_secret_result(
    ir: IntermediateRepresentation, context: AnalysisContext,
    projection: EvalAtobProjectionV1, result: RuleResult, *, match_start: int, match_end: int,
) -> bool:
    """Pin a native transformed secret result; this grants no raw suppression."""
    registry = _registry(ir, context)
    snapshot = _snapshot(ir, context)
    if registry is None or not _admitted_projection(registry, snapshot, projection):
        return False
    if (
        type(result) is not RuleResult or result.rule_id != "secret-detector"
        or result.category is not Category.SECRET
        or type(match_start) is not int or type(match_end) is not int
        or not 0 <= match_start < match_end <= len(projection.decoded_value)
        or result.extracted_value != projection.encoded_value
    ):
        return False
    result_projection = _result_projection(result, registry)
    if result_projection is _INVALID or not registry.spend(entry=True):
        return False
    if registry.ambiguous_secret_results.get(id(result)) is result:
        return False
    previous = registry.pending_secrets.get(id(result))
    if previous is not None:
        if (
            previous.result_ref is result and previous.projection is projection
            and previous.match_start == match_start and previous.match_end == match_end
            and previous.result_projection == result_projection
        ):
            return True
        registry.pending_secrets.pop(id(result), None)
        registry.ambiguous_secret_results[id(result)] = result
        return False
    assert snapshot is not None
    registry.pending_secrets[id(result)] = _EvalSecretResult(
        snapshot, projection, result, match_start, match_end, result_projection,
    )
    return True


def begin_eval_endpoint_execution(
    ir: IntermediateRepresentation, context: AnalysisContext, detector: BaseRule,
    projection: EvalAtobProjectionV1, *, caller_context: object,
    eval_form: Literal["direct", "indirect"], strict: bool,
) -> EvalEndpointExecutionV1 | None:
    """Called only after the native endpoint adapter proves live eval entry."""
    from bundleInspector.rules.detectors.endpoints import EndpointDetector

    registry = _registry(ir, context)
    snapshot = _snapshot(ir, context)
    if (
        registry is None or type(detector) is not EndpointDetector
        or not _admitted_projection(registry, snapshot, projection)
        or eval_form not in {"direct", "indirect"} or type(strict) is not bool
        or projection.execution.eval_form != eval_form
        or projection.execution.strict is not strict
        or not registry.spend(entry=True)
    ):
        return None
    assert snapshot is not None
    # The initial adapter has no cross-producer helper-frame identity bridge.
    # Repeated executions of one outer call therefore cannot be paired by text.
    if sum(region._outer_call_node is projection.region._outer_call_node for region in snapshot.regions) != 1:
        return None
    execution = EvalEndpointExecutionV1(
        registry, snapshot, detector, projection.region._identity, caller_context, eval_form, strict,
    )
    registry.executions[id(execution)] = execution
    return execution


def _region_node(projection: EvalAtobProjectionV1, node: object) -> bool:
    return bool(
        type(node) is EvalNodeRef and node._region is projection.region._identity
        and type(node.ordinal) is int and 0 <= node.ordinal < len(projection.region.nodes)
        and projection.region.nodes[node.ordinal] is node
    )


def _outer_node(registry: _EvalConsumptionRegistry, node: object) -> bool:
    if type(node) is not dict:
        return False
    if registry.outer_nodes is None:
        nodes: dict[int, dict[str, Any]] = {}
        seen: set[int] = set()
        pending: list[object] = [registry.outer_ast]
        while pending:
            value = pending.pop()
            if not registry.spend():
                return False
            if type(value) not in {dict, list} or id(value) in seen:
                continue
            seen.add(id(value))
            if type(value) is dict:
                if type(value.get("type")) is str:
                    nodes[id(value)] = value
                pending.extend(value.values())
            else:
                pending.extend(cast(list[object], value))
        registry.outer_nodes = nodes
    return registry.outer_nodes.get(id(node)) is node


def register_eval_endpoint_consumption(
    ir: IntermediateRepresentation, context: AnalysisContext,
    execution: EvalEndpointExecutionV1, projection: EvalAtobProjectionV1,
    result: RuleResult, *, operand: EvalNodeRef | dict[str, Any],
    consumer: EvalNodeRef | dict[str, Any], decoded_value: str,
    input_spans: tuple[DecodedSourceSpan, ...], input_slices: tuple[OuterLiteralSliceV1, ...],
) -> bool:
    """Register actual native fetch consumption after live decoder/origin proof.

    The endpoint adapter owns the proof. This function only preserves its exact
    invocation/result/source identity; it never interprets a JavaScript call.
    """
    registry = _registry(ir, context)
    snapshot = _snapshot(ir, context)
    if (
        registry is None or type(execution) is not EvalEndpointExecutionV1
        or registry.executions.get(id(execution)) is not execution
        or execution._registry is not registry or execution._snapshot is not snapshot
        or not _admitted_projection(registry, snapshot, projection)
        or execution._region is not projection.region._identity
        or type(result) is not RuleResult or result.rule_id != "endpoint-detector"
        or result.category is not Category.ENDPOINT or result.value_type != "api_endpoint"
        or type(decoded_value) is not str or decoded_value != projection.decoded_value
        or type(input_spans) is not tuple
        or any(type(span) is not DecodedSourceSpan for span in input_spans)
        or input_spans != projection.decoded_source_spans
        or type(input_slices) is not tuple
        or len(input_slices) != len(projection.outer_literal_slices)
        or any(left is not right for left, right in zip(input_slices, projection.outer_literal_slices, strict=True))
    ):
        return False
    nested = (
        operand is projection.call and _region_node(projection, operand)
        and type(consumer) is EvalNodeRef and _region_node(projection, consumer)
        and consumer.node_type == "CallExpression"
    )
    completion = (
        operand is projection.region._outer_call_node
        and _region_node(projection, projection.completion_node)
        and _outer_node(registry, operand) and _outer_node(registry, consumer)
    )
    if not nested and not completion:
        return False
    result_projection = _result_projection(result, registry)
    if result_projection is _INVALID or not registry.spend(entry=True):
        return False
    receipt = EvalConsumptionReceiptV1(
        execution, projection, result, operand, consumer, decoded_value,
        input_spans, input_slices, result_projection,
    )
    registry.pending_endpoints.setdefault(id(result), []).append(receipt)
    return True


def _conversion_matches(result: RuleResult, finding: Finding, context: AnalysisContext) -> bool:
    value_matches = finding.extracted_value == result.extracted_value
    if not value_matches and result.category is Category.ENDPOINT:
        # Native endpoint conversion sanitizes URL credentials before the engine
        # captures its immutable finding authority. Preserve that existing value
        # projection without granting equal-valued unrelated results a receipt.
        value_matches = finding.extracted_value in {
            redact_url_query_values(result.extracted_value), redact_text(result.extracted_value),
        }
    return bool(
        type(result) is RuleResult and type(finding) is Finding and type(finding.evidence) is Evidence
        and finding.rule_id == result.rule_id and finding.category is result.category
        and finding.value_type == result.value_type and value_matches
        and finding.evidence.file_hash == context.file_hash and finding.evidence.file_url == context.file_url
        and finding.evidence.line == result.line and finding.evidence.column == result.column
        and finding.evidence.ast_node_type == result.ast_node_type
    )


def capture_eval_result_finding(
    ir: IntermediateRepresentation, context: AnalysisContext, rule: BaseRule,
    result: RuleResult, finding: Finding, *,
    endpoint_authority: TrustedEndpointFindingAuthority | None = None,
) -> None:
    """Join registered results only at the existing native engine conversion seam."""
    registry = _registry(ir, context)
    if registry is None or (
        id(result) not in registry.pending_secrets
        and id(result) not in registry.pending_endpoints
        and id(result) not in registry.ambiguous_secret_results
    ):
        return
    from bundleInspector.rules.detectors.endpoints import EndpointDetector
    from bundleInspector.rules.detectors.secrets import SecretDetector
    from bundleInspector.rules.semantic_evidence import TrustedEndpointFindingAuthority

    snapshot = _snapshot(ir, context)
    pending_secret = registry.pending_secrets.pop(id(result), None)
    if registry.ambiguous_secret_results.pop(id(result), None) is result:
        pending_secret = None
    pending_endpoints = registry.pending_endpoints.pop(id(result), ())
    if not _conversion_matches(result, finding, context):
        return
    if type(rule) is SecretDetector and pending_secret is not None:
        if (
            pending_secret.result_ref is result and pending_secret.snapshot is snapshot
            and _admitted_projection(registry, snapshot, pending_secret.projection)
            and _result_projection(result, registry) == pending_secret.result_projection
        ):
            finding_projection = _secret_finding_projection(finding, registry)
            if finding_projection is not _INVALID and registry.spend(entry=True):
                registry.secret_findings.append(EvalSecretFindingV1(
                    pending_secret.projection, finding, pending_secret.match_start,
                    pending_secret.match_end, pending_secret.snapshot, finding_projection,
                ))
    if (
        type(rule) is not EndpointDetector or type(endpoint_authority) is not TrustedEndpointFindingAuthority
        or not endpoint_authority.matches(finding)
    ):
        return
    for receipt in pending_endpoints:
        if (
            not registry.spend() or receipt.result_ref is not result
            or receipt.execution._detector is not rule or receipt.execution._snapshot is not snapshot
            or not _admitted_projection(registry, snapshot, receipt.projection)
            or _result_projection(result, registry) != receipt._result_projection
        ):
            continue
        registry.endpoint_findings.append(EvalEndpointFindingV1(receipt, finding, endpoint_authority))


def qualified_eval_consumptions(
    ir: IntermediateRepresentation, context: AnalysisContext, snapshot: EvalProjectionSnapshot,
    findings: list[Finding],
    trusted_authorities: Mapping[int, TrustedEndpointFindingAuthority] | None,
    *, spend: Callable[[], bool],
) -> tuple[tuple[EvalEndpointFindingV1, ...], tuple[EvalSecretFindingV1, ...]]:
    """Read live native joins after the caller revalidates public source authority."""
    registry = _registry(ir, context)
    if registry is None or _snapshot(ir, context) is not snapshot:
        return (), ()
    current: dict[int, Finding] = {}
    for finding in findings:
        if not spend():
            return (), ()
        current[id(finding)] = finding
    endpoints: list[EvalEndpointFindingV1] = []
    secrets: list[EvalSecretFindingV1] = []
    for linked in registry.endpoint_findings:
        if not spend():
            return (), ()
        receipt = linked.receipt
        authority = trusted_authorities.get(id(linked.finding)) if trusted_authorities is not None else None
        if (
            current.get(id(linked.finding)) is linked.finding
            and authority is linked.authority and authority.matches(linked.finding)
            and receipt.execution._snapshot is snapshot
            and _admitted_projection(registry, snapshot, receipt.projection)
        ):
            endpoints.append(linked)
    for linked_secret in registry.secret_findings:
        if not spend():
            return (), ()
        if (
            current.get(id(linked_secret.finding)) is linked_secret.finding
            and linked_secret._snapshot is snapshot
            and _admitted_projection(registry, snapshot, linked_secret.projection)
            and _secret_finding_projection(linked_secret.finding, registry) == linked_secret._finding_projection
        ):
            secrets.append(linked_secret)
    return (tuple(endpoints), tuple(secrets)) if not registry.exhausted else ((), ())
