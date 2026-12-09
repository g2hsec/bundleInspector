import json

import pytest
from pydantic import ValidationError

from bundleInspector.core.targets import UNATTRIBUTED, target_rollups
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    CompletenessIssue,
    Evidence,
    Finding,
    JSAsset,
    Report,
    ScanTarget,
)
from tests.test_reporter.test_package_html_views import _assert_owned_sections, _build, _expected
from tests.test_reporter.test_spooled_viewmodel import _rich_report


def report_with_targets():
    report = _rich_report()[0]
    a, b = "t-000000000001", "t-000000000002"
    report.targets = [
        ScanTarget(
            id=tid,
            key=label,
            label=label,
            group="Docs",
            status="complete",
            origin=f"https://{label}.example",
            entry_urls=[f"https://{label}.example/"],
        )
        for tid, label in ((a, "one"), (b, "two"))
    ]
    report.findings[0].target_ids = [a, b]
    report.findings[0].metadata["confirmed"] = True
    report.findings[1].target_ids = [a]
    report.assets[0].target_ids = [a, b]
    report.assets[0].first_party_target_ids = [b]
    report.completeness.issues = [
        CompletenessIssue(
            code="parse_failed", stage="parse", message="failed", details={"target_id": a}
        ),
        CompletenessIssue(
            code="ast_persistence_skipped_large",
            stage="parse",
            message="cache",
            details={"target_id": b},
        ),
    ]
    return report


def test_groups_deduplicate_shared_evidence_and_scope_coverage():
    report = report_with_targets()
    a, b = [t.id for t in report.targets]
    summary = target_rollups(report)
    rows, groups = summary["targets"], summary["groups"]
    assert (
        rows[a]["assets_third_party"]
        == rows[b]["assets_first_party"]
        == groups["Docs"]["assets_total"]
        == 1
    )
    assert (
        rows[a]["shared_findings"]
        == rows[b]["shared_findings"]
        == groups["Docs"]["shared_findings"]
        == 1
    )
    assert rows[a]["findings_total"] == groups["Docs"]["findings_total"] == 2
    assert rows[b]["findings_total"] == rows[b]["confirmed"] == 1
    assert (rows[a]["coverage_status"], rows[b]["coverage_status"]) == ("partial", "complete")
    assert summary["unattributed"]["findings_total"] == len(report.findings) - 2
    expected = _expected(report)
    assert expected["schema"] == 2 and expected["facets"]["target"][a] == [0, 1]
    assert expected["facets"]["target"][UNATTRIBUTED] == list(range(2, len(report.findings)))
    assert expected["coverage_by_target"] == {a: [0], b: [1], UNATTRIBUTED: []}
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        _assert_owned_sections(actual, expected)
    run = json.loads(SARIFReporter().generate(report))["runs"][0]
    assert run["properties"]["targets"][0] == {
        "id": a,
        "label": "one",
        "origin": "https://one.example",
    }
    assert run["results"][0]["properties"]["targetIds"] == [a, b]


def test_legacy_sparse_shape_and_target_identity_validation():
    report = Report(seed_urls=["https://one.example/", "https://two.example/"])
    assert "targets" not in report.model_dump()
    assert "target" not in _expected(report)["facets"]
    asset = JSAsset(url="app.js")
    assert not {"target_ids", "first_party_target_ids"}.intersection(asset.model_dump())
    assert JSAsset(url="app.js", target_ids=["b", "a", "a"]).target_ids == ["a", "b"]
    target = report_with_targets().targets[0]
    with pytest.raises(ValidationError, match="duplicate report target ID"):
        Report(targets=[target, target])
    for model in (Report, JSAsset, Evidence, Finding):
        assert model.model_json_schema(mode="serialization")["properties"]


async def test_persisted_attribution_renders_exactly_like_the_live_model(tmp_path, monkeypatch):
    from bundleInspector.reporter import package_html, package_sarif
    from bundleInspector.reporter.dashboard_reporter import DashboardReporter
    from tests.test_reporter.test_package_sarif import _snapshot

    _, snapshot, decoded = await _snapshot(tmp_path, monkeypatch, report=report_with_targets())
    assert len(decoded.targets) == 2 and len(decoded.findings[0].target_ids) == 2
    assert "".join(package_html.iter_package_html(snapshot)) == DashboardReporter(
        recordwise_redaction=True
    ).generate(decoded)
    assert "".join(package_sarif.iter_package_sarif(snapshot)) == SARIFReporter(
        recordwise_redaction=True
    ).generate(decoded)
