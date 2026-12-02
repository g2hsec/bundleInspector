"""Recordwise projection retains one report-wide policy and its safety budgets."""

from __future__ import annotations

import asyncio
import inspect
import json
import weakref

import pytest
from pydantic import ValidationError

import bundleInspector.cli as cli
import bundleInspector.reporter.redaction as redaction
from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Cluster,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    FindingSourceProtectionInterval,
    JSAsset,
    Report,
    Severity,
)
from tests.test_reporter import test_redaction_hardening as existing

SECRET = "PRIVATE_RECORDWISE_SECRET_491027"


def _report(count=4):
    assets = [JSAsset(
        id=f"asset-{index}", url=f"https://example.test/{index}.js?token={SECRET}",
        content=f'const label = "{SECRET}";'.encode(), content_hash="a" * 64,
        sourcemap_content=json.dumps({"sourcesContent": [SECRET]}).encode(),
        provenance=[AssetProvenance(url=f"https://cdn.test/{index}.js")],
        headers={"content-type": "application/javascript", "authorization": SECRET},
    ) for index in range(count)]
    findings = [Finding(
        id=f"finding-{index}", rule_id="fixture", category=Category.CONFIG,
        title=f"configuration {index}: {SECRET}", severity=Severity.INFO,
        confidence=Confidence.HIGH, extracted_value=f"ordinary-{index}",
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="a" * 64,
                          line=1, snippet=f'const label = "{SECRET}";'),
        metadata={"nested": [{"message": SECRET, "ordinary": "한글🙂"}]},
    ) for index in range(count)]
    # A later record supplies the secret used in earlier arrays/header fields.
    findings[-1].category = Category.SECRET
    findings[-1].extracted_value = SECRET
    findings[-1].masked_value = "[MASKED]"
    findings[0].source_protection_intervals = (FindingSourceProtectionInterval(
        file_hash="a" * 64, codepoint_start=0, codepoint_end=1,
    ),)
    report = Report(
        id="recordwise-report", job_id="recordwise-job", assets=assets, findings=findings,
        config={"message": SECRET, "_resume_signature": "a" * 64},
        correlations=[Correlation(
            id=f"correlation-{i}", source_finding_id=findings[0].id,
            target_finding_id=findings[-1].id, edge_type=list(EdgeType)[0],
            confidence=Confidence.HIGH, reasoning=SECRET, metadata={"ordinary": [SECRET]},
        ) for i in range(count)],
        clusters=[Cluster(
            id=f"cluster-{i}", name=SECRET, description="fixture",
            finding_ids=[f.id for f in findings], common_traits={"message": SECRET},
        ) for i in range(count)],
    )
    provision_dashboard_join_context(report)
    return report


@pytest.mark.parametrize("visible_chars", [0, 4, 12])
@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize("include_raw_assets", [False, True])
@pytest.mark.parametrize("honor_existing_mask", [False, True])
def test_recordwise_matches_whole_projection_and_isolates_models(
    visible_chars, public, include_raw_assets, honor_existing_mask,
):
    report = _report()
    before = report.model_dump()
    options = {"visible_chars": visible_chars, "public": public,
               "include_raw_assets": include_raw_assets, "honor_existing_mask": honor_existing_mask}
    expected = redaction.sanitize_report_copy(report, **options)
    actual = redaction.sanitize_report_copy(report, recordwise_redaction=True, **options)
    assert actual.model_dump() == expected.model_dump()
    assert actual.model_dump_json() == expected.model_dump_json()
    assert SECRET in actual.model_dump_json()
    assert actual.dashboard_join_context == expected.dashboard_join_context
    assert actual.source_redaction_authority is None
    for source, a, b in zip(report.findings, actual.findings, expected.findings, strict=True):
        assert a.dashboard_join_context == b.dashboard_join_context
        assert a.source_protection_intervals == b.source_protection_intervals
        assert redaction._has_finding_redaction_proof(a)
        assert a is not source and a.evidence is not source.evidence
    actual.findings[0].metadata["nested"][0]["ordinary"] = "changed"
    actual.assets[0].provenance[0].url = "changed"
    assert report.model_dump() == before


def test_only_one_projected_record_dictionary_is_live(monkeypatch):
    report = _report(40)
    original = redaction._redact_model_fields
    refs = []
    seen_types = []

    class ProjectedRecord(dict):
        pass

    def observed(value, *args, **kwargs):
        trusted_type = kwargs["trusted_type"]
        is_record = trusted_type in (JSAsset, Finding, Correlation, Cluster)
        if is_record:
            # Previous record dictionaries must already have become models.
            assert all(ref() is None for ref in refs)
        result = original(value, *args, **kwargs)
        if is_record:
            result = ProjectedRecord(result)
            refs.append(weakref.ref(result))
            seen_types.append(trusted_type)
        if trusted_type is Report:
            for field, model in (("assets", JSAsset), ("findings", Finding),
                                 ("correlations", Correlation), ("clusters", Cluster)):
                assert all(type(record) is model for record in result[field])
        return result

    monkeypatch.setattr(redaction, "_redact_model_fields", observed)
    sanitized = redaction.sanitize_report_copy(report, recordwise_redaction=True)
    assert seen_types == [JSAsset] * 40 + [Finding] * 40 + [Correlation] * 40 + [Cluster] * 40
    assert all(ref() is None for ref in refs)
    assert len(sanitized.findings) == 40


@pytest.mark.parametrize("as_tuple", [False, True])
@pytest.mark.parametrize("limit", [80, 250, 600, 1200, 2_097_152])
@pytest.mark.parametrize("max_depth", [9, 12])
def test_shared_traversal_budget_order_depth_and_failure_match(monkeypatch, as_tuple, limit, max_depth):
    report = _report()
    if as_tuple:
        for field in ("assets", "findings", "correlations", "clusters"):
            setattr(report, field, tuple(getattr(report, field)))
    replacements = redaction._secret_replacements(report.findings, 4, honor_existing_mask=True)
    original = redaction._TraversalBudget.consume
    traces = []
    outcomes = []
    monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", limit)
    for recordwise in (False, True):
        events = []

        def consume(self, count, events=events):
            result = original(self, count)
            events.append((count, result, self.consumed))
            return result

        monkeypatch.setattr(redaction._TraversalBudget, "consume", consume)
        try:
            data = redaction._redact_model_data(
                report, replacements, recordwise_report=recordwise, max_depth=max_depth,
            )
            outcome = Report.model_validate(data).model_dump_json()
        except (ValueError, ValidationError) as error:
            outcome = (type(error), str(error))
        traces.append(events)
        outcomes.append(outcome)
    assert traces[0] == traces[1]
    assert outcomes[0] == outcomes[1]


def test_empty_arrays_and_one_report_wide_secret_index(monkeypatch):
    original = redaction._secret_replacements
    calls = []

    def replacements(findings, *args, **kwargs):
        calls.append(len(findings))
        return original(findings, *args, **kwargs)

    monkeypatch.setattr(redaction, "_secret_replacements", replacements)
    empty = redaction.sanitize_report_copy(Report(), recordwise_redaction=True)
    assert not (empty.assets or empty.findings or empty.correlations or empty.clusters)
    redaction.sanitize_report_copy(_report(20), recordwise_redaction=True)
    assert calls == [0, 20]


def test_invalid_records_keep_complete_report_validation_paths():
    report = _report()
    report.assets[0].parser_used = "INVALID TOOL NAME"
    report.findings[0].risk_score = float("nan")
    report.correlations[0].confidence = "invalid"
    outcomes = []
    for recordwise in (False, True):
        with pytest.raises(ValidationError) as caught:
            redaction.sanitize_report_copy(report, recordwise_redaction=recordwise)
        outcomes.append((caught.value.title, [
            (item["loc"], item["type"], item["msg"]) for item in caught.value.errors()
        ]))
    assert outcomes[0] == outcomes[1]
    assert len(outcomes[0][1]) == 3


@pytest.mark.parametrize("error_type", [RuntimeError, MemoryError, asyncio.CancelledError])
async def test_record_validation_abort_preserves_previous_file_and_input(tmp_path, monkeypatch, error_type):
    report = _report()
    before = report.model_dump()
    path = tmp_path / "output.json"
    path.write_bytes(b"previous")
    original = Finding.model_validate
    calls = 0
    failure = error_type("PRIVATE_RECORDWISE_ERROR")

    def validate(cls, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise failure
        return original(*args, **kwargs)

    monkeypatch.setattr(Finding, "model_validate", classmethod(validate))
    with pytest.raises(error_type) as caught:
        await JSONReporter(recordwise_redaction=True).write(report, path)
    assert caught.value is failure
    assert calls == 2
    assert path.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [path]
    assert report.model_dump() == before


@pytest.mark.parametrize("reporter_type,options", [
    (JSONReporter, {}), (JSONReporter, {"include_raw": True}),
    (SARIFReporter, {}), (DashboardReporter, {"locale": "en"}),
    (DashboardReporter, {"locale": "ko"}),
])
@pytest.mark.parametrize("mask_secrets", [False, True])
def test_all_renderers_keep_exact_output(reporter_type, options, mask_secrets):
    report = _report()
    expected = reporter_type(mask_secrets=mask_secrets, **options).generate(report)
    actual = reporter_type(
        mask_secrets=mask_secrets, recordwise_redaction=True, **options,
    ).generate(report)
    assert actual == expected


@pytest.mark.parametrize("format", ["json", "html", "sarif"])
@pytest.mark.parametrize("execution", ["legacy", "isolated"])
def test_cli_only_enables_recordwise_projection_for_isolated_execution(monkeypatch, format, execution):
    config = cli.Config(output={"format": format}, performance={"execution": execution})
    original = redaction._redact_report_record_array
    calls = []

    def observed(*args, **kwargs):
        calls.append(kwargs["child_type"])
        return original(*args, **kwargs)

    monkeypatch.setattr(redaction, "_redact_report_record_array", observed)
    reporter = cli._build_reporter(config)
    assert reporter.recordwise_redaction is (execution == "isolated")
    reporter.generate(_report())
    assert calls == ([JSAsset, Finding, Correlation, Cluster] if execution == "isolated" else [])


# Exercise existing independent privacy assertions with the new projection
# selected only for Report roots. Do not weaken or copy their expected values.
@pytest.mark.parametrize("contract", [
    existing.test_model_aware_raw_asset_opt_in_redacts_without_dropping_content,
    existing.test_invalid_utf8_raw_asset_fails_closed_and_raw_off_skips_byte_traversal,
    existing.test_model_aware_summary_and_nested_any_preserve_only_declared_structure,
    existing.test_dataclass_any_boundary_redacts_credentials_and_persistence,
    existing.test_arbitrary_model_hooks_aliases_and_namedtuple_project_to_inert_data,
    existing.test_any_boundary_trust_exclusions_scalars_and_descriptors_fail_closed,
    existing.test_total_budget_admits_legal_findings_assets_and_provenance_shape,
    existing.test_model_aware_sanitizer_drops_authority_and_rebinds_dashboard_context,
    existing.test_generic_sanitizer_drops_malformed_authority_without_traversing_it,
    existing.test_model_aware_depth_and_cycle_exhaustion_collapse_arbitrary_models,
    existing.test_short_secret_preserves_only_declared_resume_signature_contract,
], ids=lambda function: function.__name__)
async def test_existing_privacy_contract_with_recordwise_projection(contract, monkeypatch, tmp_path):
    original = redaction._redact_model_data
    selected = []

    def recordwise(value, *args, **kwargs):
        if type(value) is Report:
            kwargs["recordwise_report"] = True
            selected.append(True)
        return original(value, *args, **kwargs)

    monkeypatch.setattr(redaction, "_redact_model_data", recordwise)
    fixtures = {"monkeypatch": monkeypatch, "tmp_path": tmp_path}
    parameters = inspect.signature(contract).parameters
    result = contract(**{name: fixtures[name] for name in parameters})
    if inspect.isawaitable(result):
        await result
    assert selected, "the existing contract must exercise Report projection"
