"""Request-local WP-07B runtime endpoint link canary.

The adapter consumes the existing runtime observation, structured endpoint IR, and
correlation-continuation authorities.  It does not collect runtime data, emit findings, or
mutate any report/storage/scheduler result.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Final, Literal

from bundleInspector.core.checkpoint_schedule import (
    AdaptiveResumeCanaryMode,
    AdaptiveResumeCanaryStatus,
)
from bundleInspector.core.correlation_frontier_resume import (
    CorrelationFrontierResumeResultV1,
    CorrelationSemanticSnapshotV1,
)
from bundleInspector.core.endpoint_structured_ir import (
    EndpointHoleResolutionState,
    HoleSegment,
    LiteralSegment,
    StructuredEndpointTemplateIr,
)
from bundleInspector.core.runtime_observation import (
    HTTP_REQUEST_EVIDENCE,
    canonical_origin_identity,
    canonical_runtime_url_identity,
    join_evidence_facts,
    normalize_evidence_facts,
    runtime_evidence_order_key,
    runtime_observation_marker,
)
from bundleInspector.core.url_utils import safe_urlparse as urlparse
from bundleInspector.storage.models import Report

RUNTIME_ENDPOINT_JOIN_SCHEMA_REVISION: Final = "runtime-endpoint-join-v1"
MAX_RUNTIME_ENDPOINT_CANDIDATES: Final = 512
MAX_RUNTIME_ENDPOINT_OBSERVATIONS: Final = 4_096
MAX_RUNTIME_ENDPOINT_COMPARISONS: Final = 131_072
MAX_DECLARED_HOLE_DOMAIN_VALUES: Final = 16
MAX_DECLARED_HOLE_DOMAIN_SCALARS: Final = 255
MIN_RUNTIME_ENDPOINT_SPECIFICITY_MARGIN: Final = 1

_CANDIDATE_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_PASS_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_METHOD = re.compile(r"[A-Z][A-Z0-9-]{0,31}\Z")


class RuntimeEndpointJoinState(str, Enum):
    UNIQUE_MATCH = "unique_match"
    AMBIGUOUS_MATCH = "ambiguous_match"
    METHOD_CONFLICT = "method_conflict"
    NO_MATCH = "no_match"
    COVERAGE_INSUFFICIENT = "coverage_insufficient"


class RuntimeEndpointJoinReason(str, Enum):
    CANARY_OFF = "canary_off"
    ROLLBACK = "rollback"
    CONFORMANT = "conformant_runtime_endpoint_join"
    RUNTIME_COVERAGE_INSUFFICIENT = "runtime_coverage_insufficient"
    RUNTIME_OBSERVATION_CONFLICT = "runtime_observation_conflict"
    CORRELATION_CONTINUATION_CONFLICT = "correlation_continuation_conflict"
    TEMPLATE_CONFLICT = "endpoint_template_conflict"
    WORK_BOUND_UNAVAILABLE = "runtime_join_work_bound_unavailable"
    PRODUCER_UNAVAILABLE = "runtime_join_producer_unavailable"


@dataclass(frozen=True, slots=True)
class RuntimeEndpointCandidateV1:
    """One caller-bound endpoint candidate backed by the WP-04B IR."""

    candidate_key: str
    template_ir: StructuredEndpointTemplateIr = field(repr=False)
    runtime_origin: str | None = field(default=None, repr=False)
    declared_hole_domains: tuple[tuple[str, tuple[str, ...]], ...] = field(
        default=(),
        repr=False,
    )
    high_risk_root: bool = False


@dataclass(frozen=True, slots=True)
class RuntimeEndpointJoinRequestV1:
    mode: AdaptiveResumeCanaryMode
    legacy_result: object = field(repr=False)
    candidates: tuple[RuntimeEndpointCandidateV1, ...]
    runtime_report: Report = field(repr=False)
    observed_request_evidence: Mapping[object, Iterable[str]] | None = field(repr=False)
    correlation_result: CorrelationFrontierResumeResultV1 | None = field(repr=False)
    required_correlation_pass: str


@dataclass(frozen=True, slots=True)
class RuntimeEndpointLinkV1:
    candidate_key: str
    method: str
    canonical_url: str = field(repr=False)
    facts: tuple[str, ...] = field(repr=False)
    specificity_score: int


@dataclass(frozen=True, slots=True)
class RuntimeEndpointJoinDecisionV1:
    candidate_key: str
    state: RuntimeEndpointJoinState
    link_count: int = 0
    runtime_confirmed: bool = False

    def __post_init__(self) -> None:
        if self.link_count < 0:
            raise ValueError("runtime_endpoint_link_count_must_be_non_negative")
        if self.runtime_confirmed != (
            self.state is RuntimeEndpointJoinState.UNIQUE_MATCH and self.link_count > 0
        ):
            raise ValueError("runtime_endpoint_confirmation_must_be_unique")


@dataclass(frozen=True, slots=True)
class RuntimeEndpointJoinTelemetryV1:
    mode: AdaptiveResumeCanaryMode
    status: AdaptiveResumeCanaryStatus
    reason: RuntimeEndpointJoinReason
    candidate_count: int = 0
    observation_count: int = 0
    unique_match_count: int = 0
    ambiguous_match_count: int = 0
    method_conflict_count: int = 0
    no_match_count: int = 0
    coverage_insufficient_count: int = 0
    runtime_confirmed_count: int = 0
    derived_output_count: int = 0
    high_risk_roots_total: int = 0
    high_risk_roots_complete: int = 0
    canary_activation_count: Literal[0, 1] = 0
    ambiguous_false_promotion_count: Literal[0] = 0
    method_conflict_false_promotion_count: Literal[0] = 0
    partial_coverage_dormant_promotion_count: Literal[0] = 0
    six_channel_semantic_delta_count: Literal[0] = 0
    report_payload_delta_count: Literal[0] = 0
    finding_membership_mutated: Literal[False] = False
    suppression_mutated: Literal[False] = False
    triage_mutated: Literal[False] = False
    report_payload_mutated: Literal[False] = False
    storage_mutated: Literal[False] = False
    scheduler_mutated: Literal[False] = False
    correlation_mutated: Literal[False] = False
    production_wired: Literal[False] = False
    legacy_unchanged: Literal[True] = True

    def __post_init__(self) -> None:
        counts = (
            self.candidate_count,
            self.observation_count,
            self.unique_match_count,
            self.ambiguous_match_count,
            self.method_conflict_count,
            self.no_match_count,
            self.coverage_insufficient_count,
            self.runtime_confirmed_count,
            self.derived_output_count,
            self.high_risk_roots_total,
            self.high_risk_roots_complete,
        )
        if any(type(value) is not int or value < 0 for value in counts):
            raise ValueError("runtime_endpoint_join_counts_must_be_non_negative_ints")
        classified = (
            self.unique_match_count
            + self.ambiguous_match_count
            + self.method_conflict_count
            + self.no_match_count
            + self.coverage_insufficient_count
        )
        if classified != self.candidate_count:
            raise ValueError("runtime_endpoint_join_candidate_counts_do_not_reconcile")
        if self.runtime_confirmed_count != self.unique_match_count:
            raise ValueError("runtime_endpoint_join_confirmation_count_mismatch")
        if self.high_risk_roots_complete > self.high_risk_roots_total:
            raise ValueError("runtime_endpoint_high_risk_root_counts_do_not_reconcile")
        if self.status is AdaptiveResumeCanaryStatus.ACTIVE:
            if (
                self.reason is not RuntimeEndpointJoinReason.CONFORMANT
                or self.canary_activation_count != 1
                or self.high_risk_roots_complete != self.high_risk_roots_total
            ):
                raise ValueError("active_runtime_endpoint_join_telemetry_inconsistent")
        elif self.canary_activation_count != 0 or self.derived_output_count != 0:
            raise ValueError("closed_runtime_endpoint_join_must_have_zero_derived_output")


@dataclass(frozen=True, slots=True)
class RuntimeEndpointJoinResultV1:
    output_result: object = field(repr=False)
    legacy_result: object = field(repr=False)
    decisions: tuple[RuntimeEndpointJoinDecisionV1, ...]
    links: tuple[RuntimeEndpointLinkV1, ...] = field(repr=False)
    telemetry: RuntimeEndpointJoinTelemetryV1

    def __post_init__(self) -> None:
        if self.output_result is not self.legacy_result:
            raise ValueError("runtime_endpoint_join_must_preserve_exact_legacy_result")
        if len(self.links) != self.telemetry.derived_output_count:
            raise ValueError("runtime_endpoint_join_derived_output_count_mismatch")
        if len(self.decisions) != self.telemetry.candidate_count:
            raise ValueError("runtime_endpoint_join_decision_count_mismatch")


@dataclass(frozen=True, slots=True)
class _CompiledCandidate:
    candidate: RuntimeEndpointCandidateV1
    matcher: re.Pattern[str] = field(repr=False)
    absolute: bool
    origin_identity: str | None = field(repr=False)
    specificity_score: int


class _JoinConflict(Exception):
    pass


class _JoinUnavailable(Exception):
    pass


class _JoinWorkBound(Exception):
    pass


def _decisions_for_state(
    candidates: tuple[RuntimeEndpointCandidateV1, ...],
    state: RuntimeEndpointJoinState,
) -> tuple[RuntimeEndpointJoinDecisionV1, ...]:
    return tuple(
        RuntimeEndpointJoinDecisionV1(candidate_key=candidate.candidate_key, state=state)
        for candidate in sorted(candidates, key=lambda item: item.candidate_key)
    )


def _telemetry(
    request: RuntimeEndpointJoinRequestV1,
    *,
    status: AdaptiveResumeCanaryStatus,
    reason: RuntimeEndpointJoinReason,
    decisions: tuple[RuntimeEndpointJoinDecisionV1, ...] = (),
    links: tuple[RuntimeEndpointLinkV1, ...] = (),
    observation_count: int = 0,
    candidates: tuple[RuntimeEndpointCandidateV1, ...] = (),
) -> RuntimeEndpointJoinTelemetryV1:
    def count(state: RuntimeEndpointJoinState) -> int:
        return sum(decision.state is state for decision in decisions)

    high_risk_total = sum(candidate.high_risk_root for candidate in candidates)
    active = status is AdaptiveResumeCanaryStatus.ACTIVE
    return RuntimeEndpointJoinTelemetryV1(
        mode=request.mode,
        status=status,
        reason=reason,
        candidate_count=len(decisions),
        observation_count=observation_count,
        unique_match_count=count(RuntimeEndpointJoinState.UNIQUE_MATCH),
        ambiguous_match_count=count(RuntimeEndpointJoinState.AMBIGUOUS_MATCH),
        method_conflict_count=count(RuntimeEndpointJoinState.METHOD_CONFLICT),
        no_match_count=count(RuntimeEndpointJoinState.NO_MATCH),
        coverage_insufficient_count=count(RuntimeEndpointJoinState.COVERAGE_INSUFFICIENT),
        runtime_confirmed_count=sum(decision.runtime_confirmed for decision in decisions),
        derived_output_count=len(links),
        high_risk_roots_total=high_risk_total,
        high_risk_roots_complete=high_risk_total if active else 0,
        canary_activation_count=1 if active else 0,
    )


def _result(
    request: RuntimeEndpointJoinRequestV1,
    *,
    status: AdaptiveResumeCanaryStatus,
    reason: RuntimeEndpointJoinReason,
    decisions: tuple[RuntimeEndpointJoinDecisionV1, ...] = (),
    links: tuple[RuntimeEndpointLinkV1, ...] = (),
    observation_count: int = 0,
    candidates: tuple[RuntimeEndpointCandidateV1, ...] = (),
) -> RuntimeEndpointJoinResultV1:
    telemetry = _telemetry(
        request,
        status=status,
        reason=reason,
        decisions=decisions,
        links=links,
        observation_count=observation_count,
        candidates=candidates,
    )
    return RuntimeEndpointJoinResultV1(
        output_result=request.legacy_result,
        legacy_result=request.legacy_result,
        decisions=decisions,
        links=links,
        telemetry=telemetry,
    )


def _declared_domains(candidate: RuntimeEndpointCandidateV1) -> dict[str, tuple[str, ...]]:
    holes = {
        segment.hole_id
        for segment in candidate.template_ir.template_segments
        if isinstance(segment, HoleSegment)
    }
    domains: dict[str, tuple[str, ...]] = {}
    for raw_hole_id, raw_values in candidate.declared_hole_domains:
        if raw_hole_id not in holes or raw_hole_id in domains:
            raise _JoinConflict
        if (
            not isinstance(raw_values, tuple)
            or not raw_values
            or len(raw_values) > MAX_DECLARED_HOLE_DOMAIN_VALUES
        ):
            raise _JoinConflict
        values: list[str] = []
        for value in raw_values:
            if (
                type(value) is not str
                or not value
                or len(value) > MAX_DECLARED_HOLE_DOMAIN_SCALARS
                or any(character in value for character in "/?#")
                or any(ord(character) < 32 or ord(character) == 127 for character in value)
            ):
                raise _JoinConflict
            values.append(value)
        canonical = tuple(sorted(set(values)))
        if len(canonical) != len(values):
            raise _JoinConflict
        domains[raw_hole_id] = canonical
    return domains


def _in_authority(prefix: str) -> bool:
    scheme_end = prefix.find("://")
    return scheme_end >= 0 and "/" not in prefix[scheme_end + 3 :]


def _compile_candidate(candidate: RuntimeEndpointCandidateV1) -> _CompiledCandidate:
    if (
        type(candidate) is not RuntimeEndpointCandidateV1
        or type(candidate.candidate_key) is not str
        or _CANDIDATE_KEY.fullmatch(candidate.candidate_key) is None
        or type(candidate.template_ir) is not StructuredEndpointTemplateIr
        or type(candidate.high_risk_root) is not bool
    ):
        raise _JoinConflict
    ir = candidate.template_ir
    if ir.method_state != "UNKNOWN" and _METHOD.fullmatch(ir.method_state) is None:
        raise _JoinConflict
    domains = _declared_domains(candidate)
    pattern_parts: list[str] = []
    fixed_prefix = ""
    specificity = 0
    for segment in ir.template_segments:
        if isinstance(segment, LiteralSegment):
            if "?" in segment.value or "#" in segment.value:
                raise _JoinConflict
            pattern_parts.append(re.escape(segment.value))
            fixed_prefix += segment.value
            specificity += len(segment.value)
            continue
        if not isinstance(segment, HoleSegment):
            raise _JoinConflict
        values = domains.get(segment.hole_id)
        if segment.resolution_state is EndpointHoleResolutionState.RESOLVED:
            value = segment.resolved_value
            if (
                type(value) is not str
                or "?" in value
                or "#" in value
                or "/" in value
            ):
                raise _JoinConflict
            pattern_parts.append(re.escape(value))
            fixed_prefix += value
            specificity += len(value)
        elif segment.resolution_state is EndpointHoleResolutionState.UNRESOLVED:
            if _in_authority(fixed_prefix) and values is None:
                raise _JoinConflict
            if values is None:
                pattern_parts.append(r"[^/?#]+")
            else:
                pattern_parts.append("(?:" + "|".join(re.escape(value) for value in values) + ")")
                specificity += min(len(value) for value in values)
            fixed_prefix += "x"
        else:
            raise _JoinConflict

    absolute = fixed_prefix.lower().startswith(("http://", "https://"))
    origin_identity: str | None = None
    if not absolute:
        if type(candidate.runtime_origin) is not str:
            raise _JoinConflict
        origin_identity = canonical_origin_identity(candidate.runtime_origin)
        if origin_identity is None:
            raise _JoinConflict
    elif candidate.runtime_origin is not None:
        if type(candidate.runtime_origin) is not str:
            raise _JoinConflict
        origin_identity = canonical_origin_identity(candidate.runtime_origin)
        if origin_identity is None:
            raise _JoinConflict
    try:
        matcher = re.compile(r"\A" + "".join(pattern_parts) + r"\Z")
    except re.error as error:
        raise _JoinConflict from error
    return _CompiledCandidate(
        candidate=candidate,
        matcher=matcher,
        absolute=absolute,
        origin_identity=origin_identity,
        specificity_score=specificity,
    )


def _compile_candidates(
    raw_candidates: object,
) -> tuple[tuple[RuntimeEndpointCandidateV1, ...], tuple[_CompiledCandidate, ...]]:
    if not isinstance(raw_candidates, tuple) or len(raw_candidates) > MAX_RUNTIME_ENDPOINT_CANDIDATES:
        raise _JoinWorkBound
    candidates = raw_candidates
    keys: set[str] = set()
    compiled: list[_CompiledCandidate] = []
    for candidate in candidates:
        item = _compile_candidate(candidate)
        if item.candidate.candidate_key in keys:
            raise _JoinConflict
        keys.add(item.candidate.candidate_key)
        compiled.append(item)
    compiled.sort(key=lambda item: item.candidate.candidate_key)
    return tuple(item.candidate for item in compiled), tuple(compiled)


def _continuation_is_complete(request: RuntimeEndpointJoinRequestV1) -> bool:
    result = request.correlation_result
    if (
        type(result) is not CorrelationFrontierResumeResultV1
        or type(request.required_correlation_pass) is not str
        or _PASS_NAME.fullmatch(request.required_correlation_pass) is None
    ):
        return False
    telemetry = result.telemetry
    snapshot = result.snapshot
    return bool(
        telemetry.status is AdaptiveResumeCanaryStatus.ACTIVE
        and telemetry.pass_complete
        and not telemetry.use_legacy
        and telemetry.roots_complete == telemetry.roots_total
        and telemetry.derived_output_count == 1
        and type(snapshot) is CorrelationSemanticSnapshotV1
        and result.output_result == snapshot
        and request.required_correlation_pass in snapshot.completed_passes
    )


def _normalize_observations(
    evidence: Mapping[object, Iterable[str]] | None,
) -> tuple[dict[tuple[str, str], frozenset[str]], int]:
    if evidence is None or not isinstance(evidence, Mapping):
        raise _JoinUnavailable
    normalized: dict[tuple[str, str], frozenset[str]] = {}
    raw_count = 0
    try:
        iterator = evidence.items()
        for raw_identity, raw_facts in iterator:
            raw_count += 1
            if raw_count > MAX_RUNTIME_ENDPOINT_OBSERVATIONS:
                raise _JoinWorkBound
            if not isinstance(raw_identity, (tuple, list)) or len(raw_identity) != 2:
                raise _JoinConflict
            raw_method, raw_url = raw_identity
            if type(raw_method) is not str or not raw_method.strip():
                raise _JoinConflict
            method = raw_method.strip().upper()
            if _METHOD.fullmatch(method) is None:
                raise _JoinConflict
            canonical_url = canonical_runtime_url_identity(
                raw_url,
                websocket=False,
                max_length=8_192,
            )
            facts = normalize_evidence_facts(raw_facts, allowed=HTTP_REQUEST_EVIDENCE)
            if canonical_url is None or facts is None:
                raise _JoinConflict
            identity = (method, canonical_url)
            runtime_evidence_order_key(identity)
            normalized[identity] = join_evidence_facts(
                normalized.get(identity),
                facts,
                allowed=HTTP_REQUEST_EVIDENCE,
            )
    except (_JoinConflict, _JoinWorkBound):
        raise
    except Exception as error:
        raise _JoinUnavailable from error
    return normalized, raw_count


def _matches(candidate: _CompiledCandidate, canonical_url: str) -> bool:
    try:
        parsed = urlparse(canonical_url)
    except (TypeError, ValueError, UnicodeError):
        return False
    if candidate.absolute:
        target = canonical_url
    else:
        if canonical_origin_identity(canonical_url) != candidate.origin_identity:
            return False
        target = parsed.path or "/"
    return candidate.matcher.fullmatch(target) is not None


def _join(
    candidates: tuple[_CompiledCandidate, ...],
    observations: Mapping[tuple[str, str], frozenset[str]],
) -> tuple[tuple[RuntimeEndpointJoinDecisionV1, ...], tuple[RuntimeEndpointLinkV1, ...]]:
    if len(candidates) * len(observations) > MAX_RUNTIME_ENDPOINT_COMPARISONS:
        raise _JoinWorkBound
    ambiguous: set[str] = set()
    method_conflicts: set[str] = set()
    unique_links: dict[str, list[RuntimeEndpointLinkV1]] = {}

    for method, canonical_url in sorted(observations, key=runtime_evidence_order_key):
        path_matches = [candidate for candidate in candidates if _matches(candidate, canonical_url)]
        if not path_matches:
            continue
        compatible = [
            candidate
            for candidate in path_matches
            if candidate.candidate.template_ir.method_state in {"UNKNOWN", method}
        ]
        if not compatible:
            method_conflicts.update(candidate.candidate.candidate_key for candidate in path_matches)
            continue
        compatible.sort(
            key=lambda candidate: (-candidate.specificity_score, candidate.candidate.candidate_key)
        )
        best = compatible[0]
        equally_best = [
            candidate
            for candidate in compatible
            if candidate.specificity_score == best.specificity_score
        ]
        next_score = compatible[1].specificity_score if len(compatible) > 1 else None
        has_margin = next_score is None or (
            best.specificity_score - next_score >= MIN_RUNTIME_ENDPOINT_SPECIFICITY_MARGIN
        )
        if len(equally_best) != 1 or not has_margin:
            ambiguous.update(candidate.candidate.candidate_key for candidate in compatible)
            continue
        winner_key = best.candidate.candidate_key
        ambiguous.update(
            candidate.candidate.candidate_key
            for candidate in compatible
            if candidate.candidate.candidate_key != winner_key
        )
        unique_links.setdefault(winner_key, []).append(
            RuntimeEndpointLinkV1(
                candidate_key=winner_key,
                method=method,
                canonical_url=canonical_url,
                facts=tuple(sorted(observations[(method, canonical_url)])),
                specificity_score=best.specificity_score,
            )
        )

    decisions: list[RuntimeEndpointJoinDecisionV1] = []
    allowed_unique: set[str] = set()
    for candidate in candidates:
        key = candidate.candidate.candidate_key
        if key in ambiguous:
            state = RuntimeEndpointJoinState.AMBIGUOUS_MATCH
            link_count = 0
        elif key in method_conflicts:
            state = RuntimeEndpointJoinState.METHOD_CONFLICT
            link_count = 0
        elif key in unique_links:
            state = RuntimeEndpointJoinState.UNIQUE_MATCH
            link_count = len(unique_links[key])
            allowed_unique.add(key)
        else:
            state = RuntimeEndpointJoinState.NO_MATCH
            link_count = 0
        decisions.append(
            RuntimeEndpointJoinDecisionV1(
                candidate_key=key,
                state=state,
                link_count=link_count,
                runtime_confirmed=state is RuntimeEndpointJoinState.UNIQUE_MATCH,
            )
        )
    links = tuple(
        sorted(
            (
                link
                for key in allowed_unique
                for link in unique_links[key]
            ),
            key=lambda link: (link.candidate_key, link.method, link.canonical_url),
        )
    )
    return tuple(decisions), links


def run_runtime_endpoint_join_canary(
    request: RuntimeEndpointJoinRequestV1,
) -> RuntimeEndpointJoinResultV1:
    """Derive process-local endpoint links while preserving the exact legacy result."""

    if type(request) is not RuntimeEndpointJoinRequestV1:
        raise TypeError("request_must_be_runtime_endpoint_join_v1")
    if request.mode is AdaptiveResumeCanaryMode.OFF:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.LEGACY,
            reason=RuntimeEndpointJoinReason.CANARY_OFF,
        )
    if request.mode is AdaptiveResumeCanaryMode.ROLLBACK:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.LEGACY,
            reason=RuntimeEndpointJoinReason.ROLLBACK,
        )
    if request.mode is not AdaptiveResumeCanaryMode.CANARY:
        raise TypeError("runtime_endpoint_join_mode_must_be_closed")

    try:
        candidates, compiled = _compile_candidates(request.candidates)
    except _JoinWorkBound:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=RuntimeEndpointJoinReason.WORK_BOUND_UNAVAILABLE,
        )
    except _JoinConflict:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.CONFLICT,
            reason=RuntimeEndpointJoinReason.TEMPLATE_CONFLICT,
        )

    insufficient = _decisions_for_state(
        candidates,
        RuntimeEndpointJoinState.COVERAGE_INSUFFICIENT,
    )
    try:
        marker = runtime_observation_marker(request.runtime_report)
    except Exception:
        marker = None
    if marker is None:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=RuntimeEndpointJoinReason.PRODUCER_UNAVAILABLE,
            decisions=insufficient,
            candidates=candidates,
        )
    if marker["state"] != "collected":
        status = (
            AdaptiveResumeCanaryStatus.CONFLICT
            if marker["state"] == "partial"
            else AdaptiveResumeCanaryStatus.UNAVAILABLE
        )
        return _result(
            request,
            status=status,
            reason=RuntimeEndpointJoinReason.RUNTIME_COVERAGE_INSUFFICIENT,
            decisions=insufficient,
            candidates=candidates,
        )
    if not _continuation_is_complete(request):
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.CONFLICT,
            reason=RuntimeEndpointJoinReason.CORRELATION_CONTINUATION_CONFLICT,
            decisions=insufficient,
            candidates=candidates,
        )
    try:
        observations, raw_count = _normalize_observations(request.observed_request_evidence)
        if raw_count != marker["observed_request_count"]:
            raise _JoinConflict
        decisions, links = _join(compiled, observations)
    except _JoinWorkBound:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=RuntimeEndpointJoinReason.WORK_BOUND_UNAVAILABLE,
            decisions=insufficient,
            candidates=candidates,
        )
    except _JoinConflict:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.CONFLICT,
            reason=RuntimeEndpointJoinReason.RUNTIME_OBSERVATION_CONFLICT,
            decisions=insufficient,
            candidates=candidates,
        )
    except _JoinUnavailable:
        return _result(
            request,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=RuntimeEndpointJoinReason.PRODUCER_UNAVAILABLE,
            decisions=insufficient,
            candidates=candidates,
        )
    return _result(
        request,
        status=AdaptiveResumeCanaryStatus.ACTIVE,
        reason=RuntimeEndpointJoinReason.CONFORMANT,
        decisions=decisions,
        links=links,
        observation_count=len(observations),
        candidates=candidates,
    )


__all__ = [
    "MAX_RUNTIME_ENDPOINT_CANDIDATES",
    "MAX_RUNTIME_ENDPOINT_COMPARISONS",
    "MAX_RUNTIME_ENDPOINT_OBSERVATIONS",
    "MIN_RUNTIME_ENDPOINT_SPECIFICITY_MARGIN",
    "RUNTIME_ENDPOINT_JOIN_SCHEMA_REVISION",
    "RuntimeEndpointCandidateV1",
    "RuntimeEndpointJoinDecisionV1",
    "RuntimeEndpointJoinReason",
    "RuntimeEndpointJoinRequestV1",
    "RuntimeEndpointJoinResultV1",
    "RuntimeEndpointJoinState",
    "RuntimeEndpointJoinTelemetryV1",
    "RuntimeEndpointLinkV1",
    "run_runtime_endpoint_join_canary",
]
