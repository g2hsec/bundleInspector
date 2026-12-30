"""Operational corpus certification across the real local and remote scanner paths."""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.rules.context_filter import ContextFilter
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    LoadMethod,
    Report,
    Severity,
    SourceRedactionAuthority,
    SourceSecretWitness,
)
from bundleInspector.storage.source_redaction_authority import (
    PreparedSourceRedactionAuthority,
    _PreparedWitness,
)
from bundleInspector.validation import metrics as metrics_module
from bundleInspector.validation import pipeline_metrics as pipeline_module
from bundleInspector.validation.metrics import load_manifest
from bundleInspector.validation.pipeline_metrics import (
    EXPECTED_ALL_FINDING_COUNT,
    EXPECTED_CASE_COUNT,
    EXPECTED_CORPUS_FINGERPRINT,
    EXPECTED_DIRECT_SEMANTIC_SHA256,
    EXPECTED_LABEL_COUNT,
    EXPECTED_MANIFEST_DISCOVERY_COUNT,
    EXPECTED_MANIFEST_ONLY_DISCOVERY_COUNT,
    EXPECTED_REMOTE_REQUEST_COUNT,
    EXPECTED_REMOTE_RUNTIME_CAP_PASSES,
    EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN,
    EXPECTED_SHARD_BYTES,
    EXPECTED_SHARD_FINDINGS,
    EXPECTED_STATIC_DISCOVERY_COUNT,
    EXPECTED_SUPPORT_MODULE_REQUEST_COUNT,
    EXPECTED_UNADJUDICATED_COUNT,
    PIPELINE_PROFILE_FINGERPRINT,
    REPEAT_COUNT,
    SHARD_COUNT,
    build_pipeline_shards,
    run_pipeline_corpus,
)
from scripts import run_pipeline_detection_metrics as pipeline_script
from scripts.build_detection_corpus import build_corpus

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_ROOT = REPO_ROOT / "tests" / "corpus"


def test_operational_profile_freezes_current_corpus_and_balanced_shards() -> None:
    cases = load_manifest(CORPUS_ROOT)
    gates = metrics_module.load_gates(CORPUS_ROOT / "gates.json")
    shards = build_pipeline_shards(cases)

    assert pipeline_module.MAX_ELAPSED_SECONDS is None
    assert (
        pipeline_module._ANALYSIS_ISSUE_AGGREGATION
        == "code-stage-message-first-details-v1"
    )
    assert len(cases) == EXPECTED_CASE_COUNT
    assert sum(len(case.labels) for case in cases) == EXPECTED_LABEL_COUNT
    assert tuple(shard.source_bytes for shard in shards) == EXPECTED_SHARD_BYTES
    assert [len(shard.cases) for shard in shards] == [16, 12, 13, 12]
    assert sorted(case.case_id for shard in shards for case in shard.cases) == sorted(
        case.case_id for case in cases
    )
    assert (
        metrics_module._gate_profile_fingerprint(gates)
        == pipeline_module.EXPECTED_GATE_PROFILE_FINGERPRINT
    )
    assert PIPELINE_PROFILE_FINGERPRINT == pipeline_module.EXPECTED_PIPELINE_PROFILE_FINGERPRINT
    assert (
        PIPELINE_PROFILE_FINGERPRINT
        == "cc4ced81c7a1517d39ef9ccdcd38c919c9e3b0e5610fe8ff7f0f7987515b1124"
    )


def test_operational_profile_accepts_only_frozen_case_incompleteness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    corpus = tmp_path / "corpus"
    build_corpus(corpus)
    cases = load_manifest(corpus)
    dynamic_case = next(case for case in cases if case.case_id == "route-category-negative")
    probable_case = next(case for case in cases if case.case_id == "flow-probable-positive")
    expected_event = {
        "component": "route_detector",
        "reason": "route_catalog_dynamic_mutation",
        "partial_results": True,
        "declaration_name": "AppNavigation",
        "mutation_kind": "computed_member_assignment",
        "line": 502,
    }
    def endpoint_event(reason: str, limit: int = 0) -> dict[str, object]:
        return {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": reason,
            "partial_results": True,
            "limit": limit,
            "coverage_preserved": True,
        }

    member_event = endpoint_event("member_update_semantics_unresolved")
    ambient_event = endpoint_event("ambient_property_read_unresolved")
    implicit_event = endpoint_event("implicit_coercion_unresolved")
    findings = pipeline_module._direct_findings(dynamic_case)

    assert not {
        finding.extracted_value
        for finding in findings
        if finding.value_type == "client_route"
        and finding.extracted_value.startswith("/catalog/dynamic/")
    }
    assert pipeline_module.EXPECTED_CASE_ANALYSIS_INCOMPLETE == {
        "endpoint-category-negative": (
            {
                "component": "public_config_detector",
                "rule_id": "public-config-detector",
                "phase": "static_atob_authority",
                "reason": "static_atob_effect_authority_unresolved",
                "partial_results": True,
                "limit": 256,
            },
            implicit_event,
            ambient_event,
        ),
        "route-category-negative": (member_event, expected_event),
        "flow-category-negative": (member_event,),
        "dom-sink-category-negative": (member_event,),
        "flag-sdk-positive": (ambient_event,),
        "flag-prose-negative": (ambient_event,),
        "flag-generic-method-negative": (ambient_event,),
        "upload-formdata-positive": (ambient_event,),
        "route-browser-router-positive": (
            endpoint_event("exposed_array_state_unresolved"),
            endpoint_event("ambient_property_write_unresolved"),
            ambient_event,
            implicit_event,
            member_event,
        ),
        "modern-tsx-multidetector-positive": (member_event,),
        "minified-multidetector-positive": (ambient_event, member_event),
        "dom-sink-safe-attribute-negative": (ambient_event,),
        "typed-web-flow-positive": (ambient_event, member_event),
        "typed-web-flow-shadow-negative": (
            endpoint_event("escaped_callback_graph_unresolved"),
            member_event,
            {
                "component": "location_urls",
                "phase": "member_paths",
                "reason": "member_path_budget_exhausted",
                "partial_results": True,
                "limit": 8,
                "coverage_preserved": True,
            },
        ),
    }
    shard = pipeline_module.PipelineShard(
        index=0,
        cases=(dynamic_case,),
        source_bytes=dynamic_case.asset.stat().st_size,
    )
    analysis_issues = pipeline_module._expected_analysis_issues(shard)
    assert analysis_issues == [
        {
            "code": "rule_analysis_incomplete",
            "stage": "analyze",
            "message": (
                "Rule analysis was incomplete (endpoint_detector: member_update_semantics_unresolved)"
            ),
            "retryable": False,
            "affected_count": 1,
            "details": member_event,
        },
        {
            "code": "rule_analysis_incomplete",
            "stage": "analyze",
            "message": (
                "Rule analysis was incomplete (route_detector: route_catalog_dynamic_mutation)"
            ),
            "retryable": False,
            "affected_count": 1,
            "details": expected_event,
        }
    ]
    probable_shard = pipeline_module.PipelineShard(
        index=0,
        cases=(probable_case,),
        source_bytes=probable_case.asset.stat().st_size,
    )
    assert probable_case.must_not_be_partial
    assert "expected-incomplete" not in probable_case.tags
    assert pipeline_module._expected_analysis_issues(probable_shard) == []
    assert len(pipeline_module._direct_findings(probable_case)) == 250
    cap_report = _report_with_cap_projection(0, remote=True)
    cap_issue = pipeline_module._expected_cap_issue(0, remote=True)
    assert cap_issue is not None
    cap_failures = pipeline_module._Failures()
    assert (
        pipeline_module._verify_correlation_cap_contract(
            cap_report,
            [*analysis_issues, cap_issue],
            cap_failures,
            lane="intentional-incomplete",
        )
        is not None
    )
    assert cap_failures.count == 0

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="unexpected direct detector incompleteness",
    ):
        pipeline_module._direct_findings(
            dataclasses.replace(dynamic_case, case_id="unreviewed-dynamic-route")
        )

    dynamic_source = dynamic_case.asset.read_text(encoding="utf-8")
    dynamic_mutation = 'AppNavigation[dynamicRouteMember]="/catalog/dynamic/admin-v2";\n'
    assert dynamic_source.count(dynamic_mutation) == 1
    missing_event_asset = tmp_path / "missing-event.js"
    missing_event_asset.write_text(
        dynamic_source.replace(dynamic_mutation, ""),
        encoding="utf-8",
    )
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="expected direct detector incompleteness changed",
    ):
        pipeline_module._direct_findings(
            dataclasses.replace(dynamic_case, asset=missing_event_asset)
        )

    shards = build_pipeline_shards(cases)
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_LABEL_COUNT",
        sum(len(case.labels) for case in cases),
    )
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_SHARD_BYTES",
        tuple(shard.source_bytes for shard in shards),
    )
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_CORPUS_FINGERPRINT",
        pipeline_module._corpus_fingerprint(cases),
    )
    pipeline_module._validate_frozen_profile(cases)

    complete_only = [
        (
            dataclasses.replace(case, must_not_be_partial=True)
            if case.case_id == dynamic_case.case_id
            else case
        )
        for case in cases
    ]
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_CORPUS_FINGERPRINT",
        pipeline_module._corpus_fingerprint(complete_only),
    )
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="intentional incompleteness case set changed",
    ):
        pipeline_module._validate_frozen_profile(complete_only)

    missing_tag = [
        (
            dataclasses.replace(
                case,
                tags=tuple(tag for tag in case.tags if tag != "expected-incomplete"),
            )
            if case.case_id == dynamic_case.case_id
            else case
        )
        for case in cases
    ]
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_CORPUS_FINGERPRINT",
        pipeline_module._corpus_fingerprint(missing_tag),
    )
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="expected-incomplete tag missing",
    ):
        pipeline_module._validate_frozen_profile(missing_tag)


def test_pipeline_profile_rejects_spurious_expected_incomplete_tag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    corpus = tmp_path / "corpus"
    build_corpus(corpus)
    cases = load_manifest(corpus)
    complete_case = next(
        case
        for case in cases
        if case.case_id not in pipeline_module.EXPECTED_CASE_ANALYSIS_INCOMPLETE
    )
    forged = [
        (
            dataclasses.replace(
                case,
                tags=(*case.tags, "expected-incomplete"),
            )
            if case.case_id == complete_case.case_id
            else case
        )
        for case in cases
    ]
    shards = build_pipeline_shards(forged)
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_LABEL_COUNT",
        sum(len(case.labels) for case in forged),
    )
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_SHARD_BYTES",
        tuple(shard.source_bytes for shard in shards),
    )
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_CORPUS_FINGERPRINT",
        pipeline_module._corpus_fingerprint(forged),
    )

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="expected-incomplete tag case set changed",
    ):
        pipeline_module._validate_frozen_profile(forged)


def _report_with_cap_projection(
    shard_index: int,
    *,
    remote: bool,
    quality_unknown_delta: int = 0,
    reverse_mapping_order: bool = False,
) -> Report:
    issue = pipeline_module._expected_cap_issue(shard_index, remote=remote)
    details = issue["details"] if issue is not None else {}
    assert isinstance(details, dict)
    exact = int(details.get("truncated_candidates", 0))
    unknown = int(details.get("truncated_candidates_unknown", 0)) + quality_unknown_delta
    lower_bound = exact + unknown
    truncated = issue is not None or lower_bound > 0
    quality_items = [
        ("revision", "correlation-quality-v1"),
        ("state", "truncated" if truncated else "complete"),
        (
            "reason_code",
            "correlation_graph_truncated" if truncated else "correlation_analysis_complete",
        ),
        ("candidate_attempts", 9),
        ("emitted", 7),
        ("duplicate_dropped", 2),
        ("truncated_candidates", exact),
        ("truncated_candidates_lower_bound", lower_bound),
        ("truncated_candidates_unknown", unknown),
    ]
    if reverse_mapping_order:
        quality_items.reverse()
    return Report(
        config={"correlation_quality": dict(quality_items)},
        completeness={
            "status": "partial" if issue is not None else "complete",
            "issues": [issue] if issue is not None else [],
        },
    )


def test_analysis_issue_aggregation_preserves_budget_details_and_occurrence_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = load_manifest(CORPUS_ROOT)[0]
    events = tuple(
        {
            "component": "endpoint_detector",
            "rule_id": "endpoint-detector",
            "phase": "http_provenance",
            "reason": "provenance_budget_exhausted",
            "partial_results": True,
            "limit": limit,
            "coverage_preserved": True,
        }
        for limit in (64, 32)
    )
    monkeypatch.setattr(
        pipeline_module, "EXPECTED_CASE_ANALYSIS_INCOMPLETE", {case.case_id: events},
    )
    shard = pipeline_module.PipelineShard(index=0, cases=(case,), source_bytes=0)

    assert pipeline_module._expected_analysis_issues(shard) == [
        {
            "code": "rule_analysis_incomplete",
            "stage": "analyze",
            "message": (
                "Rule analysis was incomplete "
                "(endpoint_detector: provenance_budget_exhausted)"
            ),
            "retryable": False,
            "affected_count": 2,
            "details": events[1],
        }
    ]


@pytest.mark.parametrize(
    ("mutation", "expected_failure"),
    [
        ("reverse", False), ("mapping_order", False),
        ("missing", True), ("duplicate", True), ("affected_count", True),
        ("details", True), ("message", True), ("code", True),
        ("stage", True), ("retryable", True), ("budget", True), ("status", True),
    ],
)
def test_report_issue_comparison_preserves_exact_multiset(
    mutation: str,
    expected_failure: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    analysis_issue = {
        "code": "rule_analysis_incomplete",
        "stage": "analyze",
        "message": "Rule analysis was incomplete (endpoint_detector: provenance_budget_exhausted)",
        "retryable": False,
        "affected_count": 2,
        "details": {"reason": "provenance_budget_exhausted", "limit": 32},
    }
    cap_report = _report_with_cap_projection(0, remote=True)
    issues = [analysis_issue, pipeline_module._expected_cap_issue(0, remote=True)]
    issues = json.loads(json.dumps(issues))
    status = "partial"
    if mutation == "reverse":
        issues.reverse()
    elif mutation == "mapping_order":
        issues = [dict(reversed(tuple(issue.items()))) for issue in issues]
    elif mutation == "missing":
        issues.pop(0)
    elif mutation == "duplicate":
        issues.append(issues[0])
    elif mutation == "details":
        issues[0]["details"]["limit"] = 64
    elif mutation == "budget":
        issues[1]["details"]["truncated_candidates"] += 1
    elif mutation == "status":
        status = "complete"
    else:
        issues[0][mutation] = {
            "affected_count": 1, "message": "different", "code": "different",
            "stage": "different", "retryable": True,
        }[mutation]
    report = Report(
        config=cap_report.config,
        completeness={"status": status, "issues": issues},
    )
    for field in (
        "EXPECTED_SHARD_FINDINGS", "EXPECTED_SHARD_ADJUDICATED",
        "EXPECTED_SHARD_UNADJUDICATED",
    ):
        monkeypatch.setattr(pipeline_module, field, (0, 0, 0, 0))
    monkeypatch.setattr(
        pipeline_module, "_expected_analysis_issues", lambda shard, remote=False: [analysis_issue],
    )

    async def persisted(report, config, failures, *, lane):
        return report

    monkeypatch.setattr(pipeline_module, "_persisted_report", persisted)
    failures = pipeline_module._Failures()
    asyncio.run(pipeline_module._verify_report(
        report, pipeline_module.Config(),
        pipeline_module.PipelineShard(index=0, cases=(), source_bytes=0),
        {}, failures, lane="issue-multiset", remote=True,
    ))
    mismatch = [item for item in failures.items if "completeness differs" in item]
    assert bool(mismatch) is expected_failure
    if not expected_failure:
        assert failures.count == 0


def test_remote_lane_adds_only_the_frozen_page_script_events() -> None:
    # F03 §9.1 items 4 and 5: a page gives each script a member-path summary that keeps at most
    # 8 writes per global path; these files write `target.innerHTML` more often.
    budget_event = {
        "component": "location_urls",
        "phase": "member_paths",
        "reason": "member_path_budget_exhausted",
        "partial_results": True,
        "limit": 8,
        "coverage_preserved": True,
    }
    assert pipeline_module.EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE == dict.fromkeys(
        (
            "dom-sink-category-negative",
            "flow-category-negative",
            "flow-confirmed-positive",
            "flow-probable-positive",
            "typed-web-flow-positive",
        ),
        (budget_event,),
    )
    cases = {case.case_id: case for case in load_manifest(REPO_ROOT / "tests" / "corpus")}
    message = "Rule analysis was incomplete (location_urls: member_path_budget_exhausted)"

    def budget_counts(case_ids: tuple[str, ...], *, remote: bool) -> list[int]:
        shard = pipeline_module.PipelineShard(
            index=0, cases=tuple(cases[case_id] for case_id in case_ids), source_bytes=0,
        )
        return [
            issue["affected_count"]
            for issue in pipeline_module._expected_analysis_issues(shard, remote=remote)
            if issue["message"] == message
        ]

    # A page-only event is expected on the remote lane alone.
    assert budget_counts(("flow-confirmed-positive",), remote=False) == []
    assert budget_counts(("flow-confirmed-positive",), remote=True) == [1]
    # The in-file event of one case and the page event of another are one aggregated issue.
    pair = ("typed-web-flow-shadow-negative", "flow-category-negative")
    assert budget_counts(pair, remote=False) == [1]
    assert budget_counts(pair, remote=True) == [2]
    # A case without page events is the same on both lanes.
    plain = ("route-category-negative",)
    plain_shard = pipeline_module.PipelineShard(
        index=0, cases=(cases[plain[0]],), source_bytes=0,
    )
    assert pipeline_module._expected_analysis_issues(
        plain_shard, remote=True,
    ) == pipeline_module._expected_analysis_issues(plain_shard)


def test_page_script_events_must_name_corpus_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    corpus = tmp_path / "corpus"
    build_corpus(corpus)
    cases = load_manifest(corpus)
    monkeypatch.setattr(
        pipeline_module,
        "EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE",
        {**pipeline_module.EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE, "no-such-case": ()},
    )
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="no-such-case: page-script incompleteness names an unknown case",
    ):
        pipeline_module._validate_frozen_profile(cases)

def test_cap_oracle_projects_only_the_remote_runtime_pass() -> None:
    # CMP-02: the same-file clique cap of every shard is implied and never projected.
    assert EXPECTED_REMOTE_RUNTIME_CAP_PASSES == (1, 1, 1, 1)
    assert EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN == (2, 4, 4, 2)

    for shard_index, unknown in enumerate(EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN):
        assert pipeline_module._expected_cap_issue(shard_index, remote=False) is None
        remote = pipeline_module._expected_cap_issue(shard_index, remote=True)
        assert remote is not None
        remote_details = remote["details"]
        assert isinstance(remote_details, dict)
        assert remote_details["truncated_candidates"] == 0
        assert remote_details["truncated_candidates_unknown"] == unknown
        assert (
            remote_details["truncated_candidates"] + remote_details["truncated_candidates_unknown"]
            == remote_details["truncated_candidates_lower_bound"]
            == remote["affected_count"]
        )
        assert remote_details["capped_passes"] == {"_add_runtime_edges": 1}


def test_cap_quality_projection_is_order_invariant_and_rejects_drift() -> None:
    forward = _report_with_cap_projection(
        0,
        remote=True,
        reverse_mapping_order=False,
    )
    reverse = _report_with_cap_projection(
        0,
        remote=True,
        reverse_mapping_order=True,
    )
    forward_failures = pipeline_module._Failures()
    reverse_failures = pipeline_module._Failures()

    forward_digest = pipeline_module._verify_correlation_cap_contract(
        forward,
        [issue.model_dump(mode="json") for issue in forward.completeness.issues],
        forward_failures,
        lane="forward",
    )
    reverse_digest = pipeline_module._verify_correlation_cap_contract(
        reverse,
        [issue.model_dump(mode="json") for issue in reverse.completeness.issues],
        reverse_failures,
        lane="reverse",
    )

    assert forward_failures.count == 0
    assert reverse_failures.count == 0
    assert forward_digest == reverse_digest

    drifted = _report_with_cap_projection(
        0,
        remote=True,
        quality_unknown_delta=1,
    )
    drift_failures = pipeline_module._Failures()
    assert (
        pipeline_module._verify_correlation_cap_contract(
            drifted,
            [issue.model_dump(mode="json") for issue in drifted.completeness.issues],
            drift_failures,
            lane="drifted",
        )
        is None
    )
    assert drift_failures.count == 1
    assert "cap arithmetic differ" in drift_failures.items[0]


def test_remote_cap_refresh_leaves_direct_and_local_semantic_oracles_unchanged() -> None:
    assert EXPECTED_SHARD_FINDINGS == (842, 1_224, 370, 921)
    assert EXPECTED_ALL_FINDING_COUNT == 3_357
    assert EXPECTED_DIRECT_SEMANTIC_SHA256 == (
        "9db0bf26e25626c4b81330c70fe5049e76456bb6a1b3f870c952aac3a21b89e2"
    )


@pytest.mark.asyncio
async def test_frozen_profile_drift_aborts_before_detector_execution(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    cases = load_manifest(CORPUS_ROOT)
    drifted = list(cases)
    drifted[0] = dataclasses.replace(
        drifted[0],
        case_id=f"{drifted[0].case_id}-drift",
    )
    detector_called = False

    def forbidden_detector(*_args: object, **_kwargs: object) -> None:
        nonlocal detector_called
        detector_called = True
        raise AssertionError("detector must not execute for a non-frozen corpus")

    monkeypatch.setattr(pipeline_module, "load_manifest", lambda _root: drifted)
    monkeypatch.setattr(pipeline_module, "run_corpus", forbidden_detector)

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="frozen operational profile",
    ):
        await run_pipeline_corpus(CORPUS_ROOT, tmp_path)
    assert detector_called is False


@pytest.mark.asyncio
async def test_manifest_byte_budget_aborts_before_manifest_loading(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    manifest = corpus / "manifest.jsonl"
    manifest.write_bytes(b"x" * (pipeline_module.MAX_MANIFEST_BYTES + 1))
    loader_called = False

    def forbidden_loader(_root: Path) -> list[object]:
        nonlocal loader_called
        loader_called = True
        raise AssertionError("oversized manifest must not be loaded")

    monkeypatch.setattr(pipeline_module, "load_manifest", forbidden_loader)

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="manifest byte budget",
    ):
        await run_pipeline_corpus(corpus, tmp_path / "work")
    assert loader_called is False


@pytest.mark.asyncio
async def test_gate_profile_byte_budget_aborts_before_manifest_loading(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "manifest.jsonl").write_text("{}\n", encoding="utf-8")
    (corpus / "gates.json").write_bytes(b"x" * (pipeline_module.MAX_GATES_BYTES + 1))
    loader_called = False

    def forbidden_loader(_root: Path) -> list[object]:
        nonlocal loader_called
        loader_called = True
        raise AssertionError("oversized gate profile must not load the manifest")

    monkeypatch.setattr(pipeline_module, "load_manifest", forbidden_loader)

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="gate profile byte budget",
    ):
        await run_pipeline_corpus(corpus, tmp_path / "work")
    assert loader_called is False


def test_failure_journal_never_exposes_values_and_has_a_byte_bound() -> None:
    case = load_manifest(CORPUS_ROOT)[0]
    leaked_value = "AKIA-DO-NOT-EMIT-THIS-VALUE"
    finding = Finding(
        rule_id="validation.synthetic",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="synthetic mismatch",
        evidence=Evidence(
            file_url=case.asset.as_uri(),
            file_hash=case.asset_fingerprint,
            line=1,
        ),
        extracted_value=leaked_value,
        value_type="unexpected_secret_subtype",
    )
    failures = pipeline_module._Failures()

    pipeline_module._case_counters(
        [case],
        [finding],
        failures,
        lane="unit",
    )
    assert leaked_value not in json.dumps(failures.items)
    assert case.labels[0].value not in json.dumps(failures.items)

    for index in range(pipeline_module.MAX_FAILURES + 10):
        failures.add(f'oversized-{index}-"' + ("\\" * 5_000) + ("\N{SNOWMAN}" * 5_000))
    encoded = json.dumps(failures.items, ensure_ascii=True).encode("utf-8")
    assert len(failures.items) <= pipeline_module.MAX_FAILURES
    assert all(
        len(message) <= pipeline_module.MAX_FAILURE_MESSAGE_CHARS for message in failures.items
    )
    assert len(encoded) <= pipeline_module.MAX_FAILURE_OUTPUT_BYTES


def test_finding_signature_v2_binds_detector_semantics_and_evidence() -> None:
    finding = _minimal_report().findings[0]
    finding.metadata.update(
        {
            "provider": "configcat",
            "provenance": {"consumer": [1, True, None], "producer": "literal"},
        }
    )
    expected = pipeline_module._finding_signature(finding)

    mutations = {
        "severity": lambda item: setattr(item, "severity", Severity.INFO),
        "confidence": lambda item: setattr(item, "confidence", Confidence.LOW),
        "title": lambda item: setattr(item, "title", "changed title"),
        "description": lambda item: setattr(item, "description", "changed description"),
        "file_hash": lambda item: setattr(item.evidence, "file_hash", "b" * 64),
        "snippet": lambda item: setattr(item.evidence, "snippet", "changed snippet"),
        "snippet_lines": lambda item: setattr(item.evidence, "snippet_lines", (2, 3)),
        "ast_node_type": lambda item: setattr(item.evidence, "ast_node_type", "CallExpression"),
        "original_file_url": lambda item: setattr(
            item.evidence,
            "original_file_url",
            "webpack:///src/original.ts",
        ),
        "original_line": lambda item: setattr(item.evidence, "original_line", 7),
        "original_column": lambda item: setattr(item.evidence, "original_column", 9),
        "detector_metadata": lambda item: item.metadata["provenance"].update(
            {"producer": "member"}
        ),
    }
    for field, mutate in mutations.items():
        changed = finding.model_copy(deep=True)
        mutate(changed)
        assert pipeline_module._finding_signature(changed) != expected, field


def test_finding_signature_v2_has_strict_ordered_ijson_metadata_policy() -> None:
    finding = _minimal_report().findings[0]
    finding.metadata = {
        "outer": {"alpha": 1, "beta": [True, 2, None]},
    }
    expected = pipeline_module._finding_signature(finding)

    reordered_map = finding.model_copy(deep=True)
    reordered_map.metadata = {
        "outer": {"beta": [True, 2, None], "alpha": 1},
    }
    assert pipeline_module._finding_signature(reordered_map) == expected

    reordered_list = finding.model_copy(deep=True)
    reordered_list.metadata["outer"]["beta"] = [2, True, None]
    assert pipeline_module._finding_signature(reordered_list) != expected

    integer_instead_of_boolean = finding.model_copy(deep=True)
    integer_instead_of_boolean.metadata["outer"]["beta"] = [1, 2, None]
    assert pipeline_module._finding_signature(integer_instead_of_boolean) != expected

    expected_derived_keys = {
        "call_graph",
        "call_names",
        "default_object_exports",
        "download_surface",
        "dynamic_imports",
        "effective_noise",
        "effective_risk_score",
        "effective_risk_tier",
        "effective_severity",
        "enclosing_scope",
        "export_scopes",
        "exports",
        "file_metadata_ref",
        "fp_reason",
        "fp_reason_code",
        "import_bindings",
        "imports",
        "initiator",
        "likely_fp",
        "load_context",
        "named_object_exports",
        "original_snippet",
        "original_snippet_lines",
        "raw_risk_score",
        "raw_risk_tier",
        "raw_severity",
        "re_export_bindings",
        "scope_parents",
        "scoped_calls",
        "source_occurrences",
        "source_occurrences_total",
        "source_occurrences_truncated",
        "test_context_reason",
        "third_party_file",
        "triage_reasons",
        "triage_state",
        # F02 §13.2: absolute URLs exist only where a lane knows the asset's pages.
        "url_resolution",
        "virtual_source",
    }
    assert pipeline_module._LANE_DERIVED_METADATA_KEYS == expected_derived_keys
    for key in expected_derived_keys:
        derived = finding.model_copy(deep=True)
        derived.metadata[key] = {"ignored": [1, 2, 3]}
        assert pipeline_module._finding_signature(derived) == expected, key

    unlisted = finding.model_copy(deep=True)
    unlisted.metadata["new_detector_provenance"] = {"producer": "literal"}
    assert pipeline_module._finding_signature(unlisted) != expected
    # Canonicalizer 3 excludes only the location-derived `test_context_reason` text; the
    # test-context classification it explains (tag, demoted severity) stays compared.
    tagged = finding.model_copy(deep=True)
    tagged.tags = [*tagged.tags, "test-context"]
    assert pipeline_module._finding_signature(tagged) != expected
    demoted = finding.model_copy(deep=True)
    demoted.metadata["pre_demotion_severity"] = "critical"
    assert pipeline_module._finding_signature(demoted) != expected
    assert pipeline_module._profile_payload()["signature_excluded_metadata_keys"] == sorted(
        pipeline_module._LANE_DERIVED_METADATA_KEYS
    )
    # Canonicalizer 4 also leaves out page-derived absolute request URLs (F02 §13.2).
    # Canonicalizer 5 leaves out the name of the finding that holds its file's shared metadata.
    referring = finding.model_copy(deep=True)
    referring.metadata["file_metadata_ref"] = "another-finding"
    assert pipeline_module._finding_signature(referring) == expected
    # It also reads numbers to 12 digits: `math.log2(26)` ends in 2 or in 3, depending on the C library.
    measured, other_library, other_value = (finding.model_copy(deep=True) for _ in range(3))
    measured.metadata["normalized_entropy"] = 0.9748277184531515
    other_library.metadata["normalized_entropy"] = 0.9748277184531513
    other_value.metadata["normalized_entropy"] = 0.97482771846
    assert pipeline_module._finding_signature(other_library) == pipeline_module._finding_signature(measured)
    assert pipeline_module._finding_signature(other_value) != pipeline_module._finding_signature(measured)
    assert pipeline_module.PIPELINE_CANONICALIZER_VERSION == 5


@pytest.mark.parametrize(
    "invalid_metadata",
    [
        {1: "non-string-key"},
        {"unsupported": {1, 2}},
        {"not-finite": float("nan")},
        {"not-finite": float("inf")},
        {"oversized": 1 << 53},
        {"invalid-unicode": "\ud800"},
    ],
)
def test_finding_signature_v2_rejects_non_ijson_metadata(
    invalid_metadata: dict[object, object],
) -> None:
    finding = _minimal_report().findings[0]
    object.__setattr__(finding, "metadata", invalid_metadata)

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._finding_signature(finding)


def test_finding_signature_v2_rejects_excessive_metadata_depth() -> None:
    nested: object = "leaf"
    for _ in range(40):
        nested = [nested]
    finding = _minimal_report().findings[0]
    finding.metadata = {"nested": nested}

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._finding_signature(finding)


def test_finding_signature_v2_rejects_metadata_node_and_byte_overflow() -> None:
    finding = _minimal_report().findings[0]
    finding.metadata = {
        "wide": [None] * pipeline_module.MAX_SIGNATURE_IJSON_NODES,
    }
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._finding_signature(finding)

    finding.metadata = {
        "wide": "x" * (pipeline_module.MAX_SIGNATURE_IJSON_BYTES + 1),
    }
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._finding_signature(finding)


def test_strict_ijson_canonicalizer_enforces_exact_byte_and_node_boundaries() -> None:
    exact_bytes = "x" * (pipeline_module.MAX_SIGNATURE_IJSON_BYTES - 2)
    rendered = pipeline_module._strict_ijson_json(exact_bytes)
    assert len(rendered.encode("ascii")) == pipeline_module.MAX_SIGNATURE_IJSON_BYTES

    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._strict_ijson_json(exact_bytes + "x")

    exact_nodes = [None] * (pipeline_module.MAX_SIGNATURE_IJSON_NODES - 1)
    pipeline_module._strict_ijson_json(exact_nodes)
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._strict_ijson_json([*exact_nodes, None])

    accepted_pairs = (pipeline_module.MAX_SIGNATURE_IJSON_NODES - 1) // 2
    pipeline_module._strict_ijson_json({f"k{index}": None for index in range(accepted_pairs)})
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._strict_ijson_json(
            {f"k{index}": None for index in range(accepted_pairs + 1)}
        )


def test_strict_ijson_canonicalizer_streams_before_joining(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden_full_render(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("strict canonicalization must not call json.dumps")

    monkeypatch.setattr(pipeline_module.json, "dumps", forbidden_full_render)
    near_cap = "x" * (pipeline_module.MAX_SIGNATURE_IJSON_BYTES - 2)

    assert pipeline_module._strict_ijson_json("ok") == '"ok"'
    with pytest.raises(
        pipeline_module.PipelineCorpusError,
        match="strict I-JSON",
    ):
        pipeline_module._strict_ijson_json([near_cap, near_cap])


@pytest.mark.parametrize(
    "value",
    [
        "",
        '"\\',
        "\b\t\n\f\r",
        "\x00\x1f",
        "\u00a0\ufeff",
        "\N{GRINNING FACE}",
        {"z": "\N{GRINNING FACE}", "a": ["\u00a0", True, 7]},
    ],
)
def test_strict_ijson_canonicalizer_matches_ensure_ascii_json(value: object) -> None:
    assert pipeline_module._strict_ijson_json(value) == json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _minimal_report() -> Report:
    raw = b"const token = 'AKIA-DO-NOT-PERSIST-RAW';\n"
    asset = JSAsset(
        id="asset-1",
        url="file:///fixture.js",
        content_hash="a" * 64,
        size=len(raw),
        content=raw,
        parse_success=True,
        provenance=[
            AssetProvenance(
                url="file:///fixture.js",
                method=LoadMethod.LOCAL_FILE,
            )
        ],
    )
    finding = Finding(
        id="finding-1",
        rule_id="validation.synthetic",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="synthetic secret",
        description="full structure must survive",
        evidence=Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=1,
            column=6,
            end_line=1,
            end_column=11,
            snippet=raw.decode("utf-8"),
            snippet_lines=(1, 1),
            ast_node_type="string",
        ),
        extracted_value="AKIA-DO-NOT-PERSIST-RAW",
        value_type="aws_access_key",
        tags=["one", "two"],
        metadata={"contract": {"method": "GET", "path": "/v1"}},
    )
    report = Report(
        id="report-1",
        job_id="job-1",
        seed_urls=["file:///fixture.js"],
        assets=[asset],
        findings=[finding],
        warnings=["bounded warning"],
    )
    report.compute_summary()
    return report


def test_persisted_structure_comparison_is_full_and_rejects_duplicate_ids() -> None:
    returned = _minimal_report()
    stored = sanitize_report_copy(returned)
    failures = pipeline_module._Failures()

    pipeline_module._compare_persisted_structure(
        returned,
        stored,
        failures,
        lane="unit",
    )
    assert failures.count == 0

    damaged = stored.model_copy(deep=True)
    damaged.findings[0].tags = ["changed"]
    pipeline_module._compare_persisted_structure(
        returned,
        damaged,
        failures,
        lane="unit/damaged",
    )
    assert any("full structured projection differs" in item for item in failures.items)

    duplicated = stored.model_copy(deep=True)
    duplicated.findings.append(duplicated.findings[0].model_copy(deep=True))
    pipeline_module._compare_persisted_structure(
        returned,
        duplicated,
        failures,
        lane="unit/duplicate",
    )
    assert any("duplicate finding IDs" in item for item in failures.items)


def test_source_authority_projection_compares_witness_coordinates_independent_of_digest_order() -> (
    None
):
    content_hash = "a" * 64
    prepared = PreparedSourceRedactionAuthority(
        report_id="report",
        job_id="job",
        subject_material=b"subject",
        asset_material=b"asset",
        asset_sizes=((content_hash, 20),),
        secret_count=2,
        reuse_existing=False,
        witnesses=(
            _PreparedWitness(
                content_hash=content_hash,
                content_size=20,
                byte_start=0,
                byte_end=1,
                raw=b"a",
            ),
            _PreparedWitness(
                content_hash=content_hash,
                content_size=20,
                byte_start=10,
                byte_end=11,
                raw=b"b",
            ),
        ),
        raw_pattern_count=2,
        raw_pattern_bytes=2,
        expanded_pattern_count=2,
        expanded_pattern_bytes=2,
    )
    authority = SourceRedactionAuthority(
        report_id="report",
        job_id="job",
        witnesses=(
            SourceSecretWitness(
                content_hash=content_hash,
                content_size=20,
                byte_start=10,
                byte_end=11,
                pattern_digest="0" * 64,
            ),
            SourceSecretWitness(
                content_hash=content_hash,
                content_size=20,
                byte_start=0,
                byte_end=1,
                pattern_digest="f" * 64,
            ),
        ),
        raw_pattern_count=2,
        raw_pattern_bytes=2,
        expanded_pattern_count=2,
        expanded_pattern_bytes=2,
        secret_subject_commitment="1" * 64,
        asset_set_commitment="2" * 64,
        authentication="3" * 64,
    )
    stored = Report(
        id="report",
        job_id="job",
        source_redaction_authority=authority,
    )
    failures = pipeline_module._Failures()

    pipeline_module._verify_source_redaction_authority(
        prepared,
        stored,
        failures,
        lane="unit",
    )

    assert failures.count == 0


def test_remote_fixture_asset_prefix_preserves_context_filter_test_semantics() -> None:
    assert pipeline_module._REMOTE_FIXTURE_ASSET_PREFIX == "/fixtures/assets"

    context_filter = ContextFilter()
    assert context_filter._is_test_file(
        f"http://fixture.invalid{pipeline_module._REMOTE_FIXTURE_ASSET_PREFIX}/case.js"
    )
    assert not context_filter._is_test_file("http://fixture.invalid/assets/case.js")


def test_remote_discovery_counts_are_derived_from_exact_provenance() -> None:
    static_case = SimpleNamespace(asset_fingerprint="1" * 64)
    duplicate_case = SimpleNamespace(asset_fingerprint="2" * 64)
    manifest_case = SimpleNamespace(asset_fingerprint="3" * 64)
    static_path = f"{pipeline_module._REMOTE_FIXTURE_ASSET_PREFIX}/static.js"
    duplicate_path = f"{pipeline_module._REMOTE_FIXTURE_ASSET_PREFIX}/duplicate.js"
    manifest_path = f"{pipeline_module._REMOTE_FIXTURE_ASSET_PREFIX}/manifest.js"
    fixture = SimpleNamespace(
        unexpected_paths=[],
        requests=Counter(
            {
                "/index.html": 1,
                "/asset-manifest.json": 1,
                static_path: 1,
                duplicate_path: 1,
                manifest_path: 1,
            }
        ),
        asset_paths={
            static_path: static_case,
            duplicate_path: duplicate_case,
            manifest_path: manifest_case,
        },
        support_paths=frozenset(),
        manifest_only=manifest_case,
        manifest_duplicate=duplicate_case,
    )
    report = Report(
        assets=[
            JSAsset(
                url=f"http://fixture{static_path}",
                content_hash=static_case.asset_fingerprint,
                provenance=[
                    AssetProvenance(
                        url=f"http://fixture{static_path}",
                        method=LoadMethod.SCRIPT_TAG,
                    )
                ],
            ),
            JSAsset(
                url=f"http://fixture{duplicate_path}",
                content_hash=duplicate_case.asset_fingerprint,
                provenance=[
                    AssetProvenance(
                        url=f"http://fixture{duplicate_path}",
                        method=LoadMethod.SCRIPT_TAG,
                    ),
                    AssetProvenance(
                        url=f"http://fixture{duplicate_path}",
                        method=LoadMethod.MANIFEST,
                    ),
                ],
            ),
            JSAsset(
                url=f"http://fixture{manifest_path}",
                content_hash=manifest_case.asset_fingerprint,
                provenance=[
                    AssetProvenance(
                        url=f"http://fixture{manifest_path}",
                        method=LoadMethod.MANIFEST,
                    )
                ],
            ),
        ]
    )
    failures = pipeline_module._Failures()

    assert pipeline_module._verify_remote_discovery(
        report,
        fixture,
        failures,
        lane="unit",
    ) == (2, 2, 1)
    assert failures.count == 0


@pytest.mark.no_cover
@pytest.mark.asyncio
async def test_public_corpus_passes_real_local_and_remote_operational_gate(
    tmp_path: Path,
) -> None:
    result = await run_pipeline_corpus(CORPUS_ROOT, tmp_path)

    assert result.passed, result.failures
    assert result.failure_count == 0
    assert result.corpus_fingerprint == EXPECTED_CORPUS_FINGERPRINT
    assert result.case_count == EXPECTED_CASE_COUNT
    assert result.label_count == EXPECTED_LABEL_COUNT
    assert result.all_finding_count == EXPECTED_ALL_FINDING_COUNT
    assert result.adjudicated_prediction_count == EXPECTED_LABEL_COUNT
    assert result.unadjudicated_finding_count == EXPECTED_UNADJUDICATED_COUNT
    assert result.shard_bytes == EXPECTED_SHARD_BYTES
    assert result.shard_findings == EXPECTED_SHARD_FINDINGS
    assert result.local_runs == SHARD_COUNT * REPEAT_COUNT
    assert result.remote_runs == SHARD_COUNT * REPEAT_COUNT
    assert result.persisted_report_count == SHARD_COUNT * REPEAT_COUNT * 2
    assert result.static_discovery_count == EXPECTED_STATIC_DISCOVERY_COUNT
    assert result.manifest_discovery_count == EXPECTED_MANIFEST_DISCOVERY_COUNT
    assert result.manifest_only_discovery_count == EXPECTED_MANIFEST_ONLY_DISCOVERY_COUNT
    assert set(result.local_semantic_sha256) == {result.direct_semantic_sha256}
    assert set(result.remote_semantic_sha256) == {result.direct_semantic_sha256}
    assert result.direct_semantic_sha256 == EXPECTED_DIRECT_SEMANTIC_SHA256
    assert result.remote_request_count == EXPECTED_REMOTE_REQUEST_COUNT
    assert result.support_module_request_count == EXPECTED_SUPPORT_MODULE_REQUEST_COUNT

    payload = result.to_dict()
    assert payload["passed"] is True
    assert payload["unadjudicated_finding_count"] == EXPECTED_UNADJUDICATED_COUNT
    assert "false_positive_count" not in payload
    json.dumps(payload, allow_nan=False)


def test_pipeline_metrics_cli_emits_machine_readable_result(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "result.json"
    fake = SimpleNamespace(
        passed=True,
        to_dict=lambda: {
            "passed": True,
            "profile_fingerprint": PIPELINE_PROFILE_FINGERPRINT,
        },
    )

    def fake_run(_corpus: Path, _work: Path) -> SimpleNamespace:
        print("contained scanner diagnostic")
        return fake

    monkeypatch.setattr(
        pipeline_script,
        "run_pipeline_corpus_sync",
        fake_run,
    )

    exit_code = pipeline_script.main(
        [
            "--corpus",
            str(CORPUS_ROOT),
            "--work-dir",
            str(tmp_path / "work"),
            "--output",
            str(output),
        ]
    )

    assert exit_code == 0
    captured = capsys.readouterr()
    stdout_payload = json.loads(captured.out)
    file_payload = json.loads(output.read_text(encoding="utf-8"))
    assert stdout_payload == file_payload
    assert stdout_payload["passed"] is True
    assert "contained scanner diagnostic" in captured.err


def test_pipeline_metrics_cli_contains_unexpected_operational_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail_without_leaking(_corpus: Path, _work: Path) -> None:
        raise RuntimeError("AKIA-UNEXPECTED-ERROR-MUST-NOT-LEAK")

    monkeypatch.setattr(
        pipeline_script,
        "run_pipeline_corpus_sync",
        fail_without_leaking,
    )

    exit_code = pipeline_script.main(
        [
            "--work-dir",
            str(tmp_path / "work"),
        ]
    )

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 2
    assert payload["passed"] is False
    assert payload["error_type"] == "operational_error"
    assert payload["exception_type"] == "RuntimeError"
    assert "AKIA-UNEXPECTED-ERROR-MUST-NOT-LEAK" not in captured.out
    assert "Traceback" not in captured.err


def test_pipeline_metrics_cli_emits_one_json_error_when_output_write_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake = SimpleNamespace(
        passed=True,
        to_dict=lambda: {"passed": True},
    )
    monkeypatch.setattr(
        pipeline_script,
        "run_pipeline_corpus_sync",
        lambda _corpus, _work: fake,
    )
    blocked_parent = tmp_path / "not-a-directory"
    blocked_parent.write_text("block", encoding="utf-8")

    exit_code = pipeline_script.main(
        [
            "--work-dir",
            str(tmp_path / "work"),
            "--output",
            str(blocked_parent / "result.json"),
        ]
    )

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert exit_code == 2
    assert payload["passed"] is False
    assert payload["error_type"] == "output_error"
    assert payload["exception_type"] in {"FileExistsError", "NotADirectoryError"}
    assert captured.out.count("\n{") == 0


def test_finding_signature_ignores_only_page_derived_request_urls() -> None:
    """F02 §13.2: a remote scan's absolute URLs embed its pages, so lanes compare without them."""
    finding = _minimal_report().findings[0]
    finding.metadata["request_reconstruction"] = {
        "method": "GET",
        "url": {"template": "/api/items", "resolution": "page_relative"},
    }
    expected = pipeline_module._finding_signature(finding)

    remote = finding.model_copy(deep=True)
    remote.metadata["request_reconstruction"]["url"]["absolute"] = [
        {"url": "http://127.0.0.1:54321/api/items", "basis": "page_relative"},
    ]
    remote.metadata["request_reconstruction"]["url"]["absolute_total"] = 1
    remote.metadata["url_resolution"] = {"absolute": [], "absolute_total": 0}
    assert pipeline_module._finding_signature(remote) == expected
    assert finding.metadata["request_reconstruction"]["url"] == {
        "template": "/api/items", "resolution": "page_relative",
    }

    changed = finding.model_copy(deep=True)
    changed.metadata["request_reconstruction"]["url"]["template"] = "/api/other"
    assert pipeline_module._finding_signature(changed) != expected
    assert pipeline_module._profile_payload()["signature_excluded_request_url_fields"] == [
        "absolute", "absolute_total",
    ]
