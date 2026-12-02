"""I1 evidence DTO semantics (doc 09 sec. 5.1/5.3/7.2) — analysis manifest, finding query/context,
completeness. Schema-drift / closed-object / 2020-12-dialect are covered generically in
`test_wire_contract.py` via the shared `SCHEMA_MODELS`; this module pins the analysis-specific shapes.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract import (
    ANALYSIS_SCHEMA_VERSION,
    MAX_IJSON_INTEGER,
    AnalysisCompletenessView,
    AnalysisCounts,
    AnalysisKind,
    AnalysisManifest,
    AnalysisRef,
    AvailabilityState,
    CanonicalizationError,
    CappedPassName,
    CappedPassTelemetry,
    CompletenessIssueCode,
    CompletenessIssueView,
    CompletenessTelemetry,
    ContractBodyField,
    ContractField,
    CorrelationNeighborhoodView,
    CorrelationQuality,
    EvidenceRef,
    FeatureAvailability,
    FinalizationState,
    FindingComponent,
    FindingContext,
    FindingContextLink,
    FindingQueryPage,
    FindingSummary,
    FlowEndpoint,
    FlowPathView,
    FlowStep,
    NeighborhoodEdge,
    NeighborhoodEdgeType,
    NeighborhoodNode,
    ProvenanceAttribute,
    ProvenanceKind,
    ProvenanceRecord,
    ProvenanceView,
    RequestContractAuth,
    RequestContractBody,
    RequestContractView,
    SourceSlice,
    StageCompleteness,
    canonical_json_bytes,
    decoded_byte_digest,
)
from bundleInspector.mcp_server.contract.envelopes import ReasonCode
from bundleInspector.reporter.public_view import _PUBLIC_CAPPED_PASS_NAMES

CORRELATION_COUNTER_FIELDS = (
    "candidate_attempts",
    "emitted",
    "duplicate_dropped",
    "truncated_candidates",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
)
TRIAGE_BOOLEAN_FIELDS = (
    "is_noise",
    "confirmed",
    "likely_false_positive",
)


def _integer_schema(property_schema: dict[str, object]) -> dict[str, object]:
    alternatives = property_schema.get("anyOf")
    if isinstance(alternatives, list):
        for alternative in alternatives:
            if isinstance(alternative, dict) and alternative.get("type") == "integer":
                return alternative
    if property_schema.get("type") == "integer":
        return property_schema
    raise AssertionError("integer schema branch is missing")


def _ref() -> AnalysisRef:
    return AnalysisRef(
        analysis_id="analysis-1",
        analysis_revision="ar-1",
        projection_revision="pr-1",
        analysis_kind=AnalysisKind.LOCAL,
    )


def _evidence_ref(
    *,
    finding_id: str | None = None,
    asset_ref: str | None = None,
    digest: str = "a" * 64,
    coordinate_space: str | None = None,
    span: tuple[int, int] | None = None,
) -> EvidenceRef:
    return EvidenceRef(
        analysis_id="analysis-1",
        analysis_revision="ar-1",
        projection_revision="pr-1",
        scoped_evidence_digest=digest,
        finding_id=finding_id,
        asset_ref=asset_ref,
        coordinate_space=coordinate_space,
        span=span,
    )


def _manifest() -> AnalysisManifest:
    return AnalysisManifest(
        ref=_ref(),
        evidence_ref=_evidence_ref(),
        finalization_state=FinalizationState.CANONICAL,
        counts=AnalysisCounts(findings=3, assets=1, correlations=1, clusters=0),
        parser_identities=("tree-sitter-javascript",),
        rule_identities=("endpoint-detector",),
        rule_identities_total=1,
        correlation_quality=_correlation_quality(),
        feature_availability=(
            FeatureAvailability(
                feature="runtime_observation",
                state=AvailabilityState.NOT_COLLECTED,
                reason_code="analysis_mode_local",
            ),
        ),
        stage_completeness=(
            StageCompleteness(stage="parse", state=AvailabilityState.AVAILABLE),
        ),
    )


def _finding() -> FindingSummary:
    return FindingSummary(
        finding_id="finding-1",
        evidence_ref=_evidence_ref(finding_id="finding-1"),
        dashboard_finding_ref=f"dashboard-finding-{'0' * 32}",
        category="endpoint",
        severity="medium",
        confidence="high",
        title="Endpoint",
        value_type="url",
        meaning={
            "kind": "string_clue", "basis": "text", "execution": "not_applicable",
            "security_impact": "not_assessed",
        },
        tags=("api",),
        tags_total=1,
        tags_truncated=False,
        risk_tier="P1",
        risk_score_permille=250,
    )


def _correlation_quality() -> CorrelationQuality:
    return CorrelationQuality(
        state="complete",
        reason_code=ReasonCode.CORRELATION_ANALYSIS_COMPLETE,
        candidate_attempts=1,
        emitted=1,
        duplicate_dropped=0,
        truncated_candidates=0,
        truncated_candidates_lower_bound=0,
        truncated_candidates_unknown=0,
    )


@pytest.mark.parametrize(
    "overrides",
    (
        {"candidate_attempts": 8},
        {
            "state": "truncated",
            "reason_code": ReasonCode.CORRELATION_GRAPH_TRUNCATED,
            "truncated_candidates": 7,
            "truncated_candidates_lower_bound": 9,
            "truncated_candidates_unknown": 1,
        },
        {
            "state": "truncated",
            "reason_code": ReasonCode.CORRELATION_GRAPH_TRUNCATED,
        },
    ),
)
def test_correlation_quality_rejects_impossible_counter_states(
    overrides: dict[str, object],
) -> None:
    payload = _correlation_quality().model_dump(mode="json")
    payload.update(overrides)

    with pytest.raises(ValidationError):
        CorrelationQuality.model_validate(payload)


@pytest.mark.parametrize("field_name", CORRELATION_COUNTER_FIELDS)
@pytest.mark.parametrize("invalid_count", (True, "7", 7.0))
def test_analysis_v7_correlation_counters_are_nominally_strict(
    field_name: str,
    invalid_count: object,
) -> None:
    payload = _correlation_quality().model_dump(mode="json")
    payload[field_name] = invalid_count

    with pytest.raises(ValidationError):
        CorrelationQuality.model_validate(payload)


def test_analysis_v7_counts_enforce_ijson_bound_in_models_schemas_and_canonical_json() -> None:
    complete_quality = CorrelationQuality(
        state="complete",
        reason_code=ReasonCode.CORRELATION_ANALYSIS_COMPLETE,
        candidate_attempts=MAX_IJSON_INTEGER,
        emitted=MAX_IJSON_INTEGER,
        duplicate_dropped=0,
        truncated_candidates=0,
        truncated_candidates_lower_bound=0,
        truncated_candidates_unknown=0,
    )
    truncated_quality = CorrelationQuality(
        state="truncated",
        reason_code=ReasonCode.CORRELATION_GRAPH_TRUNCATED,
        candidate_attempts=0,
        emitted=0,
        duplicate_dropped=0,
        truncated_candidates=MAX_IJSON_INTEGER,
        truncated_candidates_lower_bound=MAX_IJSON_INTEGER,
        truncated_candidates_unknown=0,
    )
    unknown_quality = CorrelationQuality(
        state="truncated",
        reason_code=ReasonCode.CORRELATION_GRAPH_TRUNCATED,
        candidate_attempts=0,
        emitted=0,
        duplicate_dropped=0,
        truncated_candidates=0,
        truncated_candidates_lower_bound=MAX_IJSON_INTEGER,
        truncated_candidates_unknown=MAX_IJSON_INTEGER,
    )
    finding_payload = _finding().model_dump(mode="json")
    finding_payload.update(
        tags_total=MAX_IJSON_INTEGER,
        tags_truncated=True,
    )
    finding = FindingSummary.model_validate(finding_payload)

    for model in (complete_quality, truncated_quality, unknown_quality, finding):
        assert canonical_json_bytes(model.model_dump(mode="json"))
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes({"count": MAX_IJSON_INTEGER + 1})

    quality_schema = CorrelationQuality.model_json_schema()["properties"]
    for field_name in CORRELATION_COUNTER_FIELDS:
        assert (
            _integer_schema(quality_schema[field_name])["maximum"]
            == MAX_IJSON_INTEGER
        )
    finding_schema = FindingSummary.model_json_schema()["properties"]
    assert finding_schema["tags_total"]["maximum"] == MAX_IJSON_INTEGER


def test_analysis_v7_counts_reject_values_above_ijson_bound() -> None:
    base_quality = _correlation_quality().model_dump(mode="json")
    for field_name in CORRELATION_COUNTER_FIELDS:
        payload = dict(base_quality)
        payload[field_name] = MAX_IJSON_INTEGER + 1
        with pytest.raises(ValidationError):
            CorrelationQuality.model_validate(payload)

    finding_payload = _finding().model_dump(mode="json")
    finding_payload.update(
        tags_total=MAX_IJSON_INTEGER + 1,
        tags_truncated=True,
    )
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(finding_payload)


@pytest.mark.parametrize("invalid_count", (True, "1", 1.0))
def test_analysis_v7_tag_count_is_nominally_strict(
    invalid_count: object,
) -> None:
    payload = _finding().model_dump(mode="json")
    payload["tags_total"] = invalid_count

    with pytest.raises(ValidationError):
        FindingSummary.model_validate(payload)


@pytest.mark.parametrize("field_name", TRIAGE_BOOLEAN_FIELDS)
@pytest.mark.parametrize("invalid_boolean", (0, 1, "false", "true"))
def test_analysis_v7_triage_booleans_are_strict(
    field_name: str,
    invalid_boolean: object,
) -> None:
    payload = _finding().model_dump(mode="json")
    payload[field_name] = invalid_boolean

    with pytest.raises(ValidationError):
        FindingSummary.model_validate(payload)
    assert (
        FindingSummary.model_json_schema()["properties"][field_name]["type"]
        == "boolean"
    )


def test_capped_pass_telemetry_accepts_only_the_closed_public_pass_set() -> None:
    assert {pass_name.value for pass_name in CappedPassName} == _PUBLIC_CAPPED_PASS_NAMES

    for pass_name in CappedPassName:
        telemetry = CappedPassTelemetry(
            pass_name=pass_name,
            dropped_lower_bound=1,
        )
        assert telemetry.pass_name is pass_name

    for invalid_name in ("PRIVATE_PASS_CANARY", "_add_future_edges", "/tmp/pass"):
        with pytest.raises(ValidationError):
            CappedPassTelemetry(
                pass_name=invalid_name,
                dropped_lower_bound=1,
            )


def test_completeness_telemetry_requires_canonical_capped_pass_order() -> None:
    first = CappedPassTelemetry(
        pass_name=CappedPassName.ADD_CALL_GRAPH_EDGES,
        dropped_lower_bound=1,
    )
    second = CappedPassTelemetry(
        pass_name=CappedPassName.ADD_CONFIG_EDGES,
        dropped_lower_bound=2,
    )
    assert CompletenessTelemetry(capped_passes=(first, second)).capped_passes == (
        first,
        second,
    )

    for invalid_rows in ((second, first), (first, first)):
        with pytest.raises(ValidationError):
            CompletenessTelemetry(capped_passes=invalid_rows)


def test_completeness_telemetry_rejects_status_code_cardinality_overflow() -> None:
    status_limit = 4096
    retained = tuple(range(status_limit))

    assert CompletenessTelemetry(status_codes=retained).status_codes == retained
    with pytest.raises(ValidationError):
        CompletenessTelemetry(status_codes=(*retained, status_limit))


def test_completeness_telemetry_schema_declares_status_bound_and_loss_flag() -> None:
    schema = CompletenessTelemetry.model_json_schema()
    status_schema = schema["properties"]["status_codes"]

    assert status_schema["maxItems"] == 4096
    assert schema["properties"]["status_codes_truncated"]["default"] is False
    telemetry = CompletenessTelemetry.model_validate(
        {"status_codes": [200], "status_codes_truncated": True}
    )
    assert telemetry.status_codes_truncated is True


def test_runtime_observation_loss_contract_is_closed_and_bounded() -> None:
    assert (
        CompletenessIssueCode.HEADLESS_RUNTIME_OBSERVATION_LIMIT.value
        == "headless_runtime_observation_limit"
    )
    telemetry = CompletenessTelemetry(
        request_limit=4096,
        websocket_limit=4096,
        truncated=True,
    )
    assert telemetry.request_limit == telemetry.websocket_limit == 4096

    schema = CompletenessTelemetry.model_json_schema()["properties"]
    assert schema["request_limit"]["anyOf"][0]["minimum"] == 0
    assert schema["websocket_limit"]["anyOf"][0]["minimum"] == 0
    assert schema["request_limit"]["anyOf"][0]["maximum"] == (1 << 63) - 1
    assert schema["websocket_limit"]["anyOf"][0]["maximum"] == (1 << 63) - 1
    for invalid in (-1, True, 1 << 63):
        with pytest.raises(ValidationError):
            CompletenessTelemetry(request_limit=invalid)


def test_evidence_dtos_build_and_are_immutable() -> None:
    manifest = _manifest()
    assert manifest.ref.analysis_kind is AnalysisKind.LOCAL
    with pytest.raises(ValidationError):
        manifest.__setattr__(
            "finalization_state",
            FinalizationState.LEGACY_PRE_FINALIZATION,
        )
    context = FindingContext(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(finding_id="finding-1"),
        summary=_finding(),
        links=(
            FindingContextLink(
                component=FindingComponent.SOURCE_SLICE,
                state=AvailabilityState.AVAILABLE,
                evidence_ref=_evidence_ref(finding_id="finding-1"),
            ),
        ),
    )
    assert context.links[0].component is FindingComponent.SOURCE_SLICE


def test_effective_triage_contract_uses_new_analysis_major() -> None:
    assert ANALYSIS_SCHEMA_VERSION == "mcp-ai-analysis-9"
    assert _manifest().schema_version == ANALYSIS_SCHEMA_VERSION
    assert _finding().schema_version == ANALYSIS_SCHEMA_VERSION

    stale = _finding().model_dump(mode="json")
    stale["schema_version"] = "mcp-ai-analysis-6"
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(stale)


def test_analysis_kind_is_required_and_closed() -> None:
    with pytest.raises(ValidationError):
        AnalysisRef.model_validate(
            {
                "analysis_id": "a",
                "analysis_revision": "r",
                "projection_revision": "p",
            }
        )
    with pytest.raises(ValidationError):
        AnalysisRef(
            analysis_id="a", analysis_revision="r", projection_revision="p", analysis_kind="hybrid"
        )


def test_evidence_dtos_reject_unknown_fields() -> None:
    evidence = _evidence_ref(finding_id="f").model_dump(mode="json")
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(
            {"finding_id": "f", "category": "endpoint", "severity": "low", "confidence": "low",
             "title": "t", "evidence_ref": evidence, "unexpected": 1}
        )


@pytest.mark.parametrize("bad", [True, 1.5, -1, "3"])
def test_risk_score_permille_is_a_strict_non_negative_int(bad: object) -> None:
    payload = _finding().model_dump(mode="json")
    payload["risk_score_permille"] = bad
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(payload)


@pytest.mark.parametrize(
    "updates",
    [
        {"span": (1, -1), "coordinate_space": "normalized_utf8"},
        {"span": (1.5, 2), "coordinate_space": "normalized_utf8"},
        {"span": (1, 2, 3), "coordinate_space": "normalized_utf8"},
        {"span": (2, 2), "coordinate_space": "normalized_utf8"},
        {"span": (3, 2), "coordinate_space": "normalized_utf8"},
        {"span": (1, 2)},
        {"coordinate_space": "normalized_utf8"},
    ],
)
def test_evidence_ref_requires_a_nonempty_coordinate_pair(
    updates: dict[str, object],
) -> None:
    payload = _evidence_ref().model_dump(mode="json")
    payload.update(updates)
    with pytest.raises(ValidationError):
        EvidenceRef.model_validate(payload)

    ok = _evidence_ref(
        coordinate_space="normalized_utf8",
        span=(10, 42),
    )
    assert ok.span == (10, 42)


@pytest.mark.parametrize(
    "field,value",
    [
        ("analysis_id", ""),
        ("analysis_revision", "x" * 161),
        ("projection_revision", "contains space"),
        ("finding_id", "contains/slash"),
        ("asset_ref", "x" * 161),
        ("coordinate_space", "contains space"),
        ("scoped_evidence_digest", "a" * 31),
        ("scoped_evidence_digest", "A" * 32),
        ("scoped_evidence_digest", "a" * 33),
        ("scoped_evidence_digest", "a" * 65),
    ],
)
def test_evidence_ref_rejects_unbounded_or_noncanonical_fields(
    field: str,
    value: object,
) -> None:
    payload = _evidence_ref().model_dump(mode="json")
    payload[field] = value
    with pytest.raises(ValidationError):
        EvidenceRef.model_validate(payload)

    assert len(_evidence_ref(digest="b" * 32).scoped_evidence_digest) == 32
    assert len(_evidence_ref(digest="b" * 64).scoped_evidence_digest) == 64


def test_evidence_dtos_are_canonicalizable_and_digest_stable() -> None:
    # No float fields, so the canonical serializer accepts every evidence DTO.
    for dto in (_manifest(), _finding(), _ref()):
        payload = dto.model_dump(mode="json")
        assert canonical_json_bytes(payload)  # does not raise
        assert decoded_byte_digest(payload) == decoded_byte_digest(payload)


def test_completeness_view_carries_stable_issue_states() -> None:
    view = AnalysisCompletenessView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(),
        status="partial",
        issues=(
            CompletenessIssueView(
                code="parse_incomplete", stage="parse",
                state=AvailabilityState.FAILED,
                reason_code=ReasonCode.ANALYSIS_ISSUE,
                affected_count=2,
            ),
        ),
        total=1,
        returned=1,
    )
    assert view.issues[0].state is AvailabilityState.FAILED
    assert view.issues[0].affected_count == 2


@pytest.mark.parametrize(
    "payload",
    [
        {
            "feature": "source_slice",
            "state": "unavailable",
            "reason_code": "request_contract_not_detected",
        },
        {
            "feature": "source_slice",
            "state": "unavailable",
            "reason_code": r"C:\Users\alice\secret.txt",
        },
        {
            "feature": "runtime_observation",
            "state": "not_collected",
            "reason_code": "sk_live_secret_canary",
        },
        {"feature": "flow_path", "state": "unavailable"},
        {
            "feature": "provenance",
            "state": "available",
            "reason_code": "provenance_not_available",
        },
    ],
)
def test_feature_availability_rejects_open_or_cross_component_reasons(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        FeatureAvailability.model_validate(payload)


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        ("not_collected", "analysis_mode_local"),
        ("not_collected", "collector_evidence_unavailable"),
        ("not_collected", "runtime_observation_reason_unspecified"),
        ("truncated", "collector_evidence_incomplete"),
        ("truncated", "legacy_resume_runtime_observation_unknown"),
        ("truncated", "runtime_observation_reason_unspecified"),
        ("unavailable", "runtime_observation_marker_missing"),
        ("unavailable", "runtime_observation_reason_unspecified"),
    ],
)
def test_runtime_feature_accepts_every_legitimate_nonavailable_reason(
    state: str,
    reason: str,
) -> None:
    feature = FeatureAvailability(
        feature="runtime_observation",
        state=AvailabilityState(state),
        reason_code=ReasonCode(reason),
    )
    assert feature.reason_code is ReasonCode(reason)


@pytest.mark.parametrize(
    "payload",
    [
        {
            "component": "request_contract",
            "state": "unavailable",
            "reason_code": "flow_path_not_detected",
        },
        {
            "component": "validation",
            "state": "not_collected",
            "reason_code": "/home/alice/project<private>/secret.txt",
        },
        {"component": "correlations", "state": "unavailable"},
        {
            "component": "flow_path",
            "state": "available",
            "reason_code": "flow_path_not_detected",
        },
        {
            "component": "request_contract",
            "state": "available",
            "anchor": "not-a-source-anchor",
        },
        {
            "component": "source_slice",
            "state": "available",
            "anchor": r"C:\Users\alice\private",
        },
    ],
)
def test_finding_context_link_rejects_invalid_atomic_shapes(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        FindingContextLink.model_validate(payload)


def test_available_source_link_may_omit_anchor_until_service_enrichment() -> None:
    link = FindingContextLink(
        component=FindingComponent.SOURCE_SLICE,
        state=AvailabilityState.AVAILABLE,
        evidence_ref=_evidence_ref(finding_id="finding-1"),
    )
    assert link.anchor is None


@pytest.mark.parametrize(
    "payload",
    [
        {
            "stage": "parse",
            "state": "failed",
            "reason_code": "retryable",
            "affected_count": 1,
        },
        {
            "stage": "parse",
            "state": "unavailable",
            "reason_code": "analysis_issue",
            "affected_count": 1,
        },
        {
            "stage": "parse",
            "state": "failed",
            "reason_code": "analysis_issue",
        },
        {
            "stage": r"C:\Users\alice\private",
            "state": "failed",
            "reason_code": "analysis_issue",
            "affected_count": 1,
        },
    ],
)
def test_stage_completeness_rejects_unsafe_or_inconsistent_rows(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        StageCompleteness.model_validate(payload)


@pytest.mark.parametrize(
    "payload",
    [
        {
            "code": r"C:\Users\alice\private",
            "stage": "parse",
            "state": "failed",
            "reason_code": "analysis_issue",
            "affected_count": 1,
        },
        {
            "code": "secret_canary_7f9a",
            "stage": "parse",
            "state": "failed",
            "reason_code": "analysis_issue",
            "affected_count": 1,
        },
        {
            "code": "parse_incomplete",
            "stage": "parse",
            "state": "failed",
            "reason_code": "retryable",
            "affected_count": 1,
        },
    ],
)
def test_completeness_issue_rejects_open_code_and_reason_channels(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        CompletenessIssueView.model_validate(payload)


def test_complete_status_rejects_issue_or_reduced_stage_evidence() -> None:
    issue = CompletenessIssueView(
        code="parse_incomplete",
        stage="parse",
        state=AvailabilityState.FAILED,
        reason_code=ReasonCode.ANALYSIS_ISSUE,
        affected_count=1,
    )
    with pytest.raises(ValidationError):
        AnalysisCompletenessView(
            analysis_ref=_ref(),
            evidence_ref=_evidence_ref(),
            status="complete",
            issues=(issue,),
            total=1,
            returned=1,
        )


def test_manifest_accepts_legitimate_sorted_multistage_rows_and_rejects_reordering() -> None:
    rows = (
        StageCompleteness(
            stage="analyze",
            state=AvailabilityState.UNAVAILABLE,
            reason_code=ReasonCode.RETRYABLE,
            affected_count=2,
        ),
        StageCompleteness(
            stage="collect",
            state=AvailabilityState.FAILED,
            reason_code=ReasonCode.ANALYSIS_ISSUE,
            affected_count=1,
        ),
    )
    manifest = AnalysisManifest(
        ref=_ref(),
        evidence_ref=_evidence_ref(),
        finalization_state=FinalizationState.CANONICAL,
        counts=AnalysisCounts(findings=0, assets=0, correlations=0, clusters=0),
        rule_identities_total=0,
        correlation_quality=_correlation_quality(),
        stage_completeness=rows,
    )
    assert tuple(row.stage.value for row in manifest.stage_completeness) == (
        "analyze",
        "collect",
    )
    for invalid_rows in (tuple(reversed(rows)), (rows[0], rows[0])):
        with pytest.raises(ValidationError):
            AnalysisManifest(
                ref=_ref(),
                evidence_ref=_evidence_ref(),
                finalization_state=FinalizationState.CANONICAL,
                counts=AnalysisCounts(
                    findings=0,
                    assets=0,
                    correlations=0,
                    clusters=0,
                ),
                rule_identities_total=0,
                correlation_quality=_correlation_quality(),
                stage_completeness=invalid_rows,
            )


def test_every_material_claim_schema_requires_an_evidence_ref() -> None:
    claim_models = (
        AnalysisManifest,
        FindingSummary,
        FindingContext,
        FindingContextLink,
        AnalysisCompletenessView,
        SourceSlice,
        RequestContractView,
        RequestContractAuth,
        RequestContractBody,
        ContractField,
        ContractBodyField,
        FlowPathView,
        FlowEndpoint,
        FlowStep,
        CorrelationNeighborhoodView,
        NeighborhoodNode,
        NeighborhoodEdge,
        ProvenanceView,
        ProvenanceRecord,
    )

    for model in claim_models:
        schema = model.model_json_schema()
        assert "evidence_ref" in schema["properties"], model.__name__
        assert "evidence_ref" in schema["required"], model.__name__


def test_analysis_v7_is_declared_on_every_specialized_view() -> None:
    for model in (
        RequestContractView,
        FlowPathView,
        CorrelationNeighborhoodView,
        ProvenanceView,
        SourceSlice,
    ):
        schema = model.model_json_schema()
        version = schema["properties"]["schema_version"]
        assert version["const"] == ANALYSIS_SCHEMA_VERSION
        assert version["default"] == ANALYSIS_SCHEMA_VERSION


def test_nested_material_claims_accept_exact_revision_and_subject_bindings() -> None:
    finding_ref = "finding-1"
    field = ContractField(
        name="accept",
        value="application/json",
        required=True,
        evidence_ref=_evidence_ref(finding_id=finding_ref),
    )
    body_field = ContractBodyField(
        name="user_id",
        value_type="string",
        evidence_ref=_evidence_ref(finding_id=finding_ref),
    )
    body = RequestContractBody(
        kind="json",
        fields=(body_field,),
        evidence_ref=_evidence_ref(finding_id=finding_ref),
    )
    request = RequestContractView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(finding_id=finding_ref),
        finding_ref=finding_ref,
        method="POST",
        url_template="/api/users/${user_id}",
        content_type="application/json",
        confidence="high",
        auth=RequestContractAuth(
            scheme="bearer",
            location="header",
            field_name="authorization",
            evidence_ref=_evidence_ref(finding_id=finding_ref),
        ),
        headers=(field,),
        body=body,
        total=2,
        returned=2,
        truncated=False,
    )
    assert request.evidence_ref.finding_id == finding_ref

    flow = FlowPathView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(finding_id=finding_ref),
        finding_ref=finding_ref,
        state="confirmed",
        direction="source_to_sink",
        source=FlowEndpoint(
            kind="request_parameter",
            line=1,
            evidence_ref=_evidence_ref(finding_id=finding_ref),
        ),
        sink=FlowEndpoint(
            kind="dom_html",
            line=2,
            evidence_ref=_evidence_ref(finding_id=finding_ref),
        ),
        steps=(
            FlowStep(
                order=0,
                description="request_parameter -> dom_html",
                evidence_ref=_evidence_ref(finding_id=finding_ref),
            ),
        ),
        step_count=1,
        total=1,
        returned=1,
        truncated=False,
    )
    assert flow.steps[0].evidence_ref.analysis_revision == _ref().analysis_revision


def test_graph_provenance_and_source_claims_accept_exact_bindings() -> None:
    finding_a = f"priv-finding-{'A' * 24}"
    finding_b = f"priv-finding-{'B' * 24}"
    asset_a = f"priv-asset-{'C' * 24}"
    asset_b = f"priv-asset-{'D' * 24}"
    edge_id = f"priv-correlation-{'E' * 24}"
    edge = NeighborhoodEdge(
        edge_id=edge_id,
        edge_type=NeighborhoodEdgeType.SAME_FILE,
        source_ref=finding_a,
        target_ref=finding_b,
        confidence="high",
        reasoning="findings located in the same asset",
        evidence_ref=_evidence_ref(),
    )
    neighborhood = CorrelationNeighborhoodView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(),
        seed_refs=(finding_a,),
        max_hops=1,
        max_nodes=2,
        max_edges=1,
        nodes=(
            NeighborhoodNode(
                finding_ref=finding_a,
                category="endpoint",
                severity="medium",
                confidence="high",
                asset_ref=asset_a,
                hop=0,
                evidence_ref=_evidence_ref(finding_id=finding_a, asset_ref=asset_a),
            ),
            NeighborhoodNode(
                finding_ref=finding_b,
                category="sink",
                severity="high",
                confidence="high",
                asset_ref=asset_b,
                hop=1,
                evidence_ref=_evidence_ref(finding_id=finding_b, asset_ref=asset_b),
            ),
        ),
        edges=(edge,),
        node_count=2,
        edge_count=1,
        total=3,
        returned=3,
        has_cycles=False,
        truncated=False,
    )
    assert neighborhood.edges[0].evidence_ref.finding_id is None

    provenance_digest = "b" * 64
    record = ProvenanceRecord(
        kind=ProvenanceKind.SOURCEMAP,
        asset_ref=asset_a,
        state=AvailabilityState.NOT_COLLECTED,
        reason_code=ReasonCode.NO_SOURCEMAP,
        evidence_digest=provenance_digest,
        evidence_ref=_evidence_ref(asset_ref=asset_a, digest=provenance_digest),
        attributes=(
            ProvenanceAttribute(name="declared", value="false"),
            ProvenanceAttribute(name="resolved", value="false"),
        ),
    )
    provenance = ProvenanceView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(),
        subject_refs=(asset_a,),
        records=(record,),
        total=1,
        returned=1,
        truncated=False,
    )
    assert provenance.records[0].evidence_ref.asset_ref == asset_a

    source_digest = "c" * 32
    source = SourceSlice(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(
            finding_id="finding-1",
            digest=source_digest,
            coordinate_space="normalized_utf8",
            span=(10, 14),
        ),
        disclosure_plan_id="plan-1",
        item_id="item-1",
        anchor_ref="anchor_1",
        analysis_revision="ar-1",
        projection_revision="pr-1",
        source_revision="sr-1",
        coordinate_space="normalized_utf8",
        text="safe",
        byte_start=10,
        byte_end=14,
        byte_length=4,
        start_line=1,
        end_line=1,
        scoped_digest=source_digest,
        redacted=False,
        truncated=False,
        source_map_relation=AvailabilityState.AVAILABLE,
        disclosure_committed_bytes=4,
        disclosure_remaining_bytes=100,
    )
    assert source.evidence_ref.span == (source.byte_start, source.byte_end)


def test_provenance_view_requires_an_unscoped_aggregate_analysis_ref() -> None:
    asset_ref = f"priv-asset-{'A' * 24}"
    view = ProvenanceView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(),
        subject_refs=(asset_ref,),
        records=(),
        total=0,
        returned=0,
        truncated=False,
    )
    assert view.evidence_ref.matches_analysis(view.analysis_ref)

    for updates in (
        {"analysis_revision": "stale-revision"},
        {"finding_id": "finding-1"},
        {"asset_ref": asset_ref},
    ):
        payload = view.model_dump(mode="json")
        payload["evidence_ref"].update(updates)
        with pytest.raises(ValidationError):
            ProvenanceView.model_validate(payload)


def test_aggregate_and_finding_refs_reject_stale_or_cross_subject_bindings() -> None:
    manifest = _manifest().model_dump(mode="json")
    manifest["evidence_ref"]["analysis_revision"] = "stale-revision"
    with pytest.raises(ValidationError):
        AnalysisManifest.model_validate(manifest)

    context = FindingContext(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(finding_id="finding-1"),
        summary=_finding(),
        links=(
            FindingContextLink(
                component=FindingComponent.PROVENANCE,
                state=AvailabilityState.AVAILABLE,
                evidence_ref=_evidence_ref(finding_id="finding-1"),
            ),
        ),
    ).model_dump(mode="json")
    context["links"][0]["evidence_ref"]["finding_id"] = "finding-2"
    with pytest.raises(ValidationError):
        FindingContext.model_validate(context)

    page = FindingQueryPage(
        analysis_ref=_ref(),
        findings=(_finding(),),
        total=1,
        returned=1,
        truncated=False,
    ).model_dump(mode="json")
    page["findings"][0]["evidence_ref"]["projection_revision"] = "stale"
    with pytest.raises(ValidationError):
        FindingQueryPage.model_validate(page)


def test_specialized_claims_reject_cross_asset_digest_and_coordinate_refs() -> None:
    finding_ref = "finding-1"
    request = RequestContractView(
        analysis_ref=_ref(),
        evidence_ref=_evidence_ref(finding_id=finding_ref, asset_ref="asset-1"),
        finding_ref=finding_ref,
        method="GET",
        url_template="/api/users",
        confidence="high",
        headers=(
            ContractField(
                name="accept",
                value="application/json",
                evidence_ref=_evidence_ref(finding_id=finding_ref, asset_ref="asset-1"),
            ),
        ),
        body=RequestContractBody(
            kind="none",
            evidence_ref=_evidence_ref(finding_id=finding_ref, asset_ref="asset-1"),
        ),
        total=1,
        returned=1,
        truncated=False,
    ).model_dump(mode="json")
    request["headers"][0]["evidence_ref"]["asset_ref"] = "asset-2"
    with pytest.raises(ValidationError):
        RequestContractView.model_validate(request)

    asset_ref = f"priv-asset-{'A' * 24}"
    provenance_digest = "d" * 64
    record = {
        "kind": "sourcemap",
        "asset_ref": asset_ref,
        "state": "not_collected",
        "reason_code": "no_sourcemap",
        "evidence_digest": provenance_digest,
        "evidence_ref": _evidence_ref(
            asset_ref=asset_ref,
            digest="e" * 64,
        ).model_dump(mode="json"),
        "attributes": [
            {"name": "declared", "value": "false"},
            {"name": "resolved", "value": "false"},
        ],
    }
    with pytest.raises(ValidationError):
        ProvenanceRecord.model_validate(record)

    source_digest = "f" * 32
    source = {
        "analysis_ref": _ref().model_dump(mode="json"),
        "evidence_ref": _evidence_ref(
            finding_id="finding-1",
            digest=source_digest,
            coordinate_space="normalized_utf8",
            span=(11, 15),
        ).model_dump(mode="json"),
        "disclosure_plan_id": "plan-1",
        "item_id": "item-1",
        "anchor_ref": "anchor_1",
        "analysis_revision": "ar-1",
        "projection_revision": "pr-1",
        "source_revision": "sr-1",
        "coordinate_space": "normalized_utf8",
        "text": "safe",
        "byte_start": 10,
        "byte_end": 14,
        "byte_length": 4,
        "start_line": 1,
        "end_line": 1,
        "scoped_digest": source_digest,
        "redacted": False,
        "truncated": False,
        "source_map_relation": "available",
        "disclosure_committed_bytes": 4,
        "disclosure_remaining_bytes": 100,
    }
    with pytest.raises(ValidationError):
        SourceSlice.model_validate(source)
