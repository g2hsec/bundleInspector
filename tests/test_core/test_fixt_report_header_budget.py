"""FIX-R4T3 item 3: a report whose header alone (everything but its findings) exceeds the report
projection budget no longer ends the command without output.

R2-01b's fit (`core.report_budget`) reduced only the findings, so every projection (storage, the
renderer sanitizer, journal capture) raised `_UnsafeModelProjection`. Stage 0 now shortens the
header lists (clusters, correlations, then assets, those no finding names first) for exactly that
case and discloses each (`report_entries_dropped`). The budget is lowered here; the real one is
2,097,152 units (about 63k local assets). On the pre-change tree the local command ends with exit 1
and no report (`wp/FIX-R4T3_header_budget.json`).
"""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.core import report_budget
from bundleInspector.core.completeness_semantics import coverage_class
from bundleInspector.core.report_budget import (
    ENTRIES_DROPPED_CODE,
    fit_report_to_projection_budget,
    projection_units,
)
from bundleInspector.reporter import redaction
from bundleInspector.storage.models import (
    Category,
    Cluster,
    CompletenessIssue,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("report header fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _asset(index: int) -> JSAsset:
    return JSAsset(
        id=f"asset-{index}", url=f"https://example.test/{index:04d}.js", content_hash=f"{index:064x}",
        size=10, parse_success=True,
    )


def _finding(index: int, asset: JSAsset) -> Finding:
    return Finding(
        id=f"finding-{index}", rule_id="header", category=Category.ENDPOINT, severity=Severity.LOW,
        confidence=Confidence.HIGH, title=f"finding {index}", extracted_value=f"/api/{index}",
        evidence=Evidence(file_url=asset.url, file_hash=asset.content_hash, line=1, snippet="s"),
        created_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def _report(assets: int, findings: int = 2, correlations: int = 0, clusters: int = 0) -> Report:
    listed = [_asset(index) for index in range(assets)]
    return Report(
        id="report", job_id="job", assets=listed,
        findings=[_finding(index, listed[index]) for index in range(findings)],
        correlations=[
            Correlation(id=f"c{index}", edge_type=EdgeType.SAME_FILE, source_finding_id="finding-0",
                        target_finding_id="finding-1", confidence=Confidence.LOW, reasoning="fixture")
            for index in range(correlations)
        ],
        clusters=[
            Cluster(id=f"k{index}", name=f"cluster {index}", finding_ids=["finding-0", "finding-1"])
            for index in range(clusters)
        ],
    )


def test_a_header_within_the_budget_is_not_changed(monkeypatch):
    report = _report(40)
    monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", projection_units(report) + 64 * 1024)
    before = report.model_dump()
    fit = fit_report_to_projection_budget(report)
    assert fit.header_dropped == {} and not fit.changed
    assert report.model_dump() == before


def test_an_oversized_header_loses_clusters_then_correlations_then_unnamed_assets(monkeypatch):
    report = _report(60, findings=2, correlations=10, clusters=10)
    # The header alone is over the limit: every projection of this report would fail.
    limit = (projection_units(report) - projection_units(_report(0, findings=0))) // 2
    monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", limit)
    monkeypatch.setattr(report_budget, "FIT_TRIGGER_HEADROOM", 0)

    fit = fit_report_to_projection_budget(report)

    assert list(fit.header_dropped) == ["clusters", "correlations", "assets"]
    assert fit.header_dropped["clusters"] == (10, 10) and fit.header_dropped["correlations"] == (10, 10)
    total, dropped = fit.header_dropped["assets"]
    assert total == 60 and len(report.assets) == 60 - dropped and 0 < dropped < 60
    # The assets the findings name are kept; the others are dropped from the end.
    assert {asset.id for asset in report.assets} >= {"asset-0", "asset-1"}
    assert [asset.id for asset in report.assets] == [f"asset-{index}" for index in range(60 - dropped)]
    assert len(report.findings) == 2
    assert projection_units(report) <= limit
    redaction.sanitize_report_copy(report)
    issues = fit.issues()
    assert [(issue["code"], issue["affected_count"], issue["details"]["field"]) for issue in issues] == [
        (ENTRIES_DROPPED_CODE, 10, "clusters"), (ENTRIES_DROPPED_CODE, 10, "correlations"),
        (ENTRIES_DROPPED_CODE, dropped, "assets"),
    ]
    assert {
        coverage_class(CompletenessIssue(stage="report", **issue)) for issue in issues
    } == {"coverage_loss"}


def _site(tmp_path, files: int):
    site = tmp_path / "site"
    site.mkdir()
    for index in range(files):
        (site / f"f{index:04d}.js").write_text(f"var unique{index} = {index};\n", encoding="utf-8")
    return site


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
def test_local_analysis_of_many_files_writes_a_report_that_discloses_the_shortened_header(
    tmp_path, monkeypatch, execution,
):
    site = _site(tmp_path, 60)
    config = tmp_path / "config.yml"
    config.write_text(
        f'cache_dir: "{(tmp_path / "cache").as_posix()}"\ntemp_dir: "{(tmp_path / "temp").as_posix()}"\n'
        f"performance:\n  execution: {execution}\n  workers: 1\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(redaction, "_MODEL_PROJECTION_FIELD_LIMIT", 1500)
    output = tmp_path / "report.json"
    result = CliRunner().invoke(cli.main, [
        "analyze", str(site), "--config", str(config), "-f", "json", "-o", str(output), "--no-banner", "-q",
    ])
    assert result.exit_code == 0, result.output
    import json

    data = json.loads(output.read_text(encoding="utf-8"))
    dropped = [issue for issue in data["completeness"]["issues"] if issue["code"] == ENTRIES_DROPPED_CODE]
    assert [(issue["details"]["field"], issue["details"]["total"]) for issue in dropped] == [("assets", 60)]
    assert len(data["assets"]) == 60 - dropped[0]["affected_count"]
    assert data["summary"]["total_js_files"] == len(data["assets"])
