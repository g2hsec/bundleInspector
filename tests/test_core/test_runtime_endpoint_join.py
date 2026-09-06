"""WP-07B focused contract for endpoint-level runtime links."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import fields

import pytest

from bundleInspector.core.checkpoint_schedule import (
    AdaptiveResumeCanaryMode,
    AdaptiveResumeCanaryStatus,
)
from bundleInspector.core.correlation_frontier_resume import (
    CorrelationFrontierReason,
    CorrelationFrontierResumeResultV1,
    CorrelationFrontierTelemetryV1,
    CorrelationSemanticSnapshotV1,
)
from bundleInspector.core.endpoint_structured_ir import (
    EndpointHoleResolutionState,
    EndpointProvenanceEdge,
    EndpointSourceSpan,
    EndpointTemplateResolutionState,
    HoleSegment,
    LiteralSegment,
    StructuredEndpointTemplateIr,
)
from bundleInspector.core.runtime_endpoint_join import (
    RuntimeEndpointCandidateV1,
    RuntimeEndpointJoinDecisionV1,
    RuntimeEndpointJoinReason,
    RuntimeEndpointJoinRequestV1,
    RuntimeEndpointJoinResultV1,
    RuntimeEndpointJoinState,
    RuntimeEndpointLinkV1,
    run_runtime_endpoint_join_canary,
)
from bundleInspector.core.runtime_observation import mark_runtime_observation
from bundleInspector.storage.models import Report

_PASS_NAME = "endpoint-correlation"


def _template(
    literals: tuple[str, ...],
    *,
    method: str = "GET",
    hole_values: tuple[str | None, ...] = (),
) -> StructuredEndpointTemplateIr:
    assert len(literals) == len(hole_values) + 1
    segments: list[LiteralSegment | HoleSegment] = []
    provenance: list[EndpointProvenanceEdge] = []
    offset = 1
    exact_parts: list[str] = []
    exact = True
    for index, literal_value in enumerate(literals):
        literal_span = EndpointSourceSpan(offset, offset + 1)
        offset += 1
        literal_id = f"literal-{index + 1}"
        literal = LiteralSegment(literal_id, literal_span, literal_value)
        segments.append(literal)
        provenance.append(
            EndpointProvenanceEdge(
                segment_id=literal_id,
                source_span=literal_span,
                source_kind="template_quasi",
                resolution_state="literal",
            )
        )
        exact_parts.append(literal_value)
        if index >= len(hole_values):
            continue
        value = hole_values[index]
        hole_span = EndpointSourceSpan(offset, offset + 1)
        offset += 1
        hole_id = f"hole-{index + 1}"
        state = (
            EndpointHoleResolutionState.RESOLVED
            if value is not None
            else EndpointHoleResolutionState.UNRESOLVED
        )
        hole = HoleSegment(
            hole_id=hole_id,
            display_name=f"${{value{index + 1}}}",
            binding_id=f"lexical:value{index + 1}",
            source_span=hole_span,
            resolution_state=state,
            resolved_value=value,
        )
        segments.append(hole)
        provenance.append(
            EndpointProvenanceEdge(
                segment_id=hole_id,
                source_span=hole_span,
                source_kind="template_expression",
                resolution_state="resolved" if value is not None else "unresolved",
            )
        )
        if value is None:
            exact = False
        else:
            exact_parts.append(value)
    return StructuredEndpointTemplateIr(
        expression_span=EndpointSourceSpan(0, offset + 1),
        template_segments=tuple(segments),
        method_state=method,
        resolution_state=(
            EndpointTemplateResolutionState.EXACT
            if exact
            else EndpointTemplateResolutionState.PARTIAL
        ),
        provenance_edges=tuple(provenance),
        exact_value="".join(exact_parts) if exact else None,
    )


def _candidate(
    key: str,
    template: StructuredEndpointTemplateIr,
    *,
    origin: str | None = "https://app.example",
    domains: tuple[tuple[str, tuple[str, ...]], ...] = (),
    high_risk: bool = True,
) -> RuntimeEndpointCandidateV1:
    return RuntimeEndpointCandidateV1(
        candidate_key=key,
        template_ir=template,
        runtime_origin=origin,
        declared_hole_domains=domains,
        high_risk_root=high_risk,
    )


def _runtime_report(state: str, count: int) -> Report:
    report = Report(job_id="wp07b")
    reasons = {
        "collected": "collector_evidence_complete",
        "partial": "collector_evidence_incomplete",
        "not_collected": "collector_evidence_unavailable",
    }
    mark_runtime_observation(
        report,
        state=state,  # type: ignore[arg-type]
        observed_request_count=count,
        reason_code=reasons[state],
    )
    return report


def _correlation_result(
    *,
    completed_passes: tuple[str, ...] = (_PASS_NAME,),
    roots_total: int = 4,
    roots_complete: int = 4,
) -> CorrelationFrontierResumeResultV1:
    snapshot = CorrelationSemanticSnapshotV1(
        canonical_edge_key_set=(),
        cluster_membership_key_set=(),
        completed_passes=completed_passes,
    )
    telemetry = CorrelationFrontierTelemetryV1(
        mode=AdaptiveResumeCanaryMode.CANARY,
        status=AdaptiveResumeCanaryStatus.ACTIVE,
        reason=CorrelationFrontierReason.CONFORMANT_COMPLETE,
        owner_ref="wp07b-owner",
        rollback_ref="wp07b-rollback",
        roots_total=roots_total,
        roots_complete=roots_complete,
        canary_activation_count=1,
        derived_output_count=1,
        pass_complete=True,
        use_legacy=False,
    )
    return CorrelationFrontierResumeResultV1(
        output_result=snapshot,
        legacy_result=(b"legacy-correlation",),
        telemetry=telemetry,
        snapshot=snapshot,
    )


def _request(
    candidates: tuple[RuntimeEndpointCandidateV1, ...],
    evidence: (
        Mapping[tuple[str, str], frozenset[str]]
        | Mapping[object, object]
    ),
    *,
    count: int | None = None,
    state: str = "collected",
    mode: AdaptiveResumeCanaryMode = AdaptiveResumeCanaryMode.CANARY,
    correlation: CorrelationFrontierResumeResultV1 | None = None,
    legacy: object | None = None,
) -> RuntimeEndpointJoinRequestV1:
    return RuntimeEndpointJoinRequestV1(
        mode=mode,
        legacy_result=legacy if legacy is not None else (b"six-channel-legacy",),
        candidates=candidates,
        runtime_report=_runtime_report(state, len(evidence) if count is None else count),
        observed_request_evidence=evidence,  # type: ignore[arg-type]
        correlation_result=correlation or _correlation_result(),
        required_correlation_pass=_PASS_NAME,
    )


def _decision(
    result: RuntimeEndpointJoinResultV1,
    key: str,
) -> RuntimeEndpointJoinDecisionV1:
    return next(item for item in result.decisions if item.candidate_key == key)


def test_query_variants_join_facts_with_deterministic_endpoint_link_semantics() -> None:
    candidate = _candidate(
        "items-by-id",
        _template(("/api/items/", ""), hole_values=(None,)),
    )
    records = [
        (
            ("GET", "https://app.example/api/items/42?attempt=dispatch"),
            frozenset({"request_dispatched"}),
        ),
        (
            ("GET", "https://app.example/api/items/42?attempt=success&token=raw-secret"),
            frozenset({"response_success"}),
        ),
    ]
    forward = run_runtime_endpoint_join_canary(_request((candidate,), dict(records)))
    reverse = run_runtime_endpoint_join_canary(_request((candidate,), dict(reversed(records))))

    assert forward.decisions == reverse.decisions
    assert forward.links == reverse.links
    assert forward.telemetry.status is AdaptiveResumeCanaryStatus.ACTIVE
    assert forward.telemetry.observation_count == 1
    assert forward.telemetry.high_risk_roots_complete == 1
    assert forward.telemetry.high_risk_roots_total == 1
    assert forward.links == (
        RuntimeEndpointLinkV1(
            candidate_key="items-by-id",
            method="GET",
            canonical_url="https://app.example/api/items/42",
            facts=("request_dispatched", "response_success"),
            specificity_score=len("/api/items/"),
        ),
    )
    assert "raw-secret" not in repr(forward)
    assert "attempt=" not in repr(forward)


def test_literal_matching_is_anchored_and_hole_never_crosses_a_path_component() -> None:
    exact = _candidate("exact", _template(("/api/items/42",)))
    component = _candidate(
        "component",
        _template(("/api/", "/detail"), hole_values=(None,)),
    )
    evidence = {
        ("GET", "https://app.example/api/items/420"): frozenset({"request_dispatched"}),
        ("GET", "https://app.example/api/a/b/detail"): frozenset({"request_dispatched"}),
    }

    result = run_runtime_endpoint_join_canary(_request((exact, component), evidence))

    assert {item.state for item in result.decisions} == {RuntimeEndpointJoinState.NO_MATCH}
    assert result.links == ()
    assert result.telemetry.runtime_confirmed_count == 0


def test_unresolved_authority_hole_matches_only_its_declared_domain() -> None:
    candidate = _candidate(
        "declared-domain",
        _template(("https://api.", "/v1"), hole_values=(None,)),
        origin=None,
        domains=(("hole-1", ("prod.example",)),),
    )
    matching = {
        ("GET", "https://api.prod.example/v1?ignored=secret"): frozenset(
            {"response_auth"}
        )
    }
    wrong_domain = {
        ("GET", "https://api.evil.example/v1"): frozenset({"response_success"})
    }

    matched = run_runtime_endpoint_join_canary(_request((candidate,), matching))
    missed = run_runtime_endpoint_join_canary(_request((candidate,), wrong_domain))

    assert matched.decisions[0].state is RuntimeEndpointJoinState.UNIQUE_MATCH
    assert missed.decisions[0].state is RuntimeEndpointJoinState.NO_MATCH
    assert len(matched.links) == 1
    assert missed.links == ()


def test_exact_static_method_conflict_has_zero_runtime_promotion() -> None:
    candidate = _candidate("post-only", _template(("/api/private",), method="POST"))
    evidence = {
        ("GET", "https://app.example/api/private"): frozenset({"response_success"})
    }

    result = run_runtime_endpoint_join_canary(_request((candidate,), evidence))

    assert result.decisions[0].state is RuntimeEndpointJoinState.METHOD_CONFLICT
    assert result.links == ()
    assert result.telemetry.method_conflict_false_promotion_count == 0
    assert result.telemetry.runtime_confirmed_count == 0


def test_equal_specificity_is_ambiguous_and_unique_best_requires_margin() -> None:
    first = _candidate(
        "ambiguous-a",
        _template(("/api/users/", ""), hole_values=(None,)),
    )
    second = _candidate(
        "ambiguous-b",
        _template(("/api/users/", ""), hole_values=(None,)),
    )
    evidence = {
        ("GET", "https://app.example/api/users/me"): frozenset({"request_dispatched"})
    }

    ambiguous = run_runtime_endpoint_join_canary(_request((first, second), evidence))

    assert {item.state for item in ambiguous.decisions} == {
        RuntimeEndpointJoinState.AMBIGUOUS_MATCH
    }
    assert ambiguous.links == ()
    assert ambiguous.telemetry.ambiguous_false_promotion_count == 0

    exact = _candidate("exact-me", _template(("/api/users/me",)))
    unique = run_runtime_endpoint_join_canary(_request((first, exact), evidence))
    assert _decision(unique, "exact-me").state is RuntimeEndpointJoinState.UNIQUE_MATCH
    assert _decision(unique, "ambiguous-a").state is RuntimeEndpointJoinState.AMBIGUOUS_MATCH
    assert tuple(link.candidate_key for link in unique.links) == ("exact-me",)


class _ExplodingMapping(Mapping[object, object]):
    def __init__(self) -> None:
        self.iterated = False

    def __getitem__(self, key: object) -> object:
        raise KeyError(key)

    def __iter__(self) -> Iterator[object]:
        self.iterated = True
        raise RuntimeError("synthetic runtime producer failure")

    def __len__(self) -> int:
        return 1


def test_partial_coverage_keeps_every_endpoint_unknown_without_reading_producer() -> None:
    evidence = _ExplodingMapping()
    candidates = (
        _candidate("high-risk-a", _template(("/admin/a",))),
        _candidate("high-risk-b", _template(("/admin/b",))),
    )
    request = _request(candidates, evidence, count=1, state="partial")

    result = run_runtime_endpoint_join_canary(request)

    assert evidence.iterated is False
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert result.telemetry.reason is RuntimeEndpointJoinReason.RUNTIME_COVERAGE_INSUFFICIENT
    assert {item.state for item in result.decisions} == {
        RuntimeEndpointJoinState.COVERAGE_INSUFFICIENT
    }
    assert result.links == ()
    assert result.telemetry.partial_coverage_dormant_promotion_count == 0
    assert result.telemetry.high_risk_roots_complete == 0


@pytest.mark.parametrize(
    "mode",
    [AdaptiveResumeCanaryMode.OFF, AdaptiveResumeCanaryMode.ROLLBACK],
)
def test_off_and_rollback_preserve_exact_six_channel_legacy_identity_without_calls(
    mode: AdaptiveResumeCanaryMode,
) -> None:
    evidence = _ExplodingMapping()
    legacy = {
        "channels": (b"html", b"json", b"sarif", b"csv", b"api", b"dashboard"),
        "report": b"byte-identical-report-payload",
    }
    request = RuntimeEndpointJoinRequestV1(
        mode=mode,
        legacy_result=legacy,
        candidates=(),
        runtime_report=Report(job_id="unmarked"),
        observed_request_evidence=evidence,  # type: ignore[arg-type]
        correlation_result=None,
        required_correlation_pass="invalid and deliberately unread",
    )

    result = run_runtime_endpoint_join_canary(request)

    assert result.output_result is legacy
    assert result.legacy_result is legacy
    assert evidence.iterated is False
    assert result.telemetry.status is AdaptiveResumeCanaryStatus.LEGACY
    assert result.telemetry.six_channel_semantic_delta_count == 0
    assert result.telemetry.report_payload_delta_count == 0
    assert result.telemetry.production_wired is False


def test_continuation_mismatch_and_runtime_producer_failure_fail_closed() -> None:
    candidate = _candidate("endpoint", _template(("/api/endpoint",)))
    evidence = {
        ("GET", "https://app.example/api/endpoint"): frozenset({"response_success"})
    }
    mismatch = run_runtime_endpoint_join_canary(
        _request(
            (candidate,),
            evidence,
            correlation=_correlation_result(completed_passes=("other-pass",)),
        )
    )
    assert mismatch.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert mismatch.telemetry.reason is RuntimeEndpointJoinReason.CORRELATION_CONTINUATION_CONFLICT
    assert mismatch.links == ()
    assert mismatch.decisions[0].state is RuntimeEndpointJoinState.COVERAGE_INSUFFICIENT

    exploding = _ExplodingMapping()
    unavailable = run_runtime_endpoint_join_canary(
        _request((candidate,), exploding, count=1)
    )
    assert unavailable.telemetry.status is AdaptiveResumeCanaryStatus.UNAVAILABLE
    assert unavailable.telemetry.reason is RuntimeEndpointJoinReason.PRODUCER_UNAVAILABLE
    assert unavailable.links == ()
    assert unavailable.telemetry.derived_output_count == 0


@pytest.mark.parametrize(
    "evidence,count",
    [
        (
            {("", "https://app.example/api/endpoint"): frozenset({"response_success"})},
            1,
        ),
        (
            {("GET", "https://app.example/api/endpoint"): frozenset({"open_fact"})},
            1,
        ),
        (
            {("GET", "https://app.example/api/endpoint"): frozenset({"response_success"})},
            2,
        ),
    ],
)
def test_conflicting_runtime_identity_fact_or_coverage_count_has_zero_derived_output(
    evidence: Mapping[object, object],
    count: int,
) -> None:
    candidate = _candidate("endpoint", _template(("/api/endpoint",)))

    result = run_runtime_endpoint_join_canary(_request((candidate,), evidence, count=count))

    assert result.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT
    assert result.telemetry.reason is RuntimeEndpointJoinReason.RUNTIME_OBSERVATION_CONFLICT
    assert result.links == ()
    assert result.telemetry.derived_output_count == 0
    assert result.decisions[0].state is RuntimeEndpointJoinState.COVERAGE_INSUFFICIENT


def test_process_local_contract_exposes_no_forbidden_public_wire_fields() -> None:
    forbidden = {
        "raw_query_value",
        "raw_secret",
        "value_hash",
        "internal_group_token",
        "internal_frontier_token",
        "subject_digest",
        "key_material",
    }
    result_fields = {item.name for item in fields(RuntimeEndpointJoinResultV1)}
    link_fields = {item.name for item in fields(RuntimeEndpointLinkV1)}

    assert not (forbidden & result_fields)
    assert not (forbidden & link_fields)
    assert "public_wire" not in result_fields
