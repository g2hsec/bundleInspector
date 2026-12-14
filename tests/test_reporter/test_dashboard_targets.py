"""F01-6 dashboard view model for multi-target reports (and the G10 per-target endpoint placement).

A report that records targets gets the schema-2 target fields, derived from the same rollups the
core produces; a legacy report keeps the schema-1 single-target view model unchanged.
"""

from __future__ import annotations

import json
from contextlib import ExitStack

import pytest

from bundleInspector.core.targets import UNATTRIBUTED, TargetRollups, target_rollups
from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.dashboard_i18n import (
    dashboard_js_message_keys,
    load_dashboard_catalogs,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.prepared_snapshot import secret_group_refs
from bundleInspector.storage.models import Category, JSAsset, Report, ScanTarget
from tests.test_reporter.test_package_html_graphs import _build as _build_graphs
from tests.test_reporter.test_package_html_graphs import _encoded, _finding
from tests.test_reporter.test_package_html_graphs import _expected as _expected_graphs
from tests.test_reporter.test_spooled_command_renderers import _renderer, _source
from tests.test_reporter.test_spooled_viewmodel import _rich_report
from tests.test_reporter.test_target_rollups import report_with_targets

_A, _B = "t-00000000000a", "t-00000000000b"
_TARGET_FIELDS = ("targets", "rollups_by_target", "rollups_by_group", "coverage_by_target")


def _two_site_report() -> Report:
    """Two sites that each request the relative ``/api/x``, plus one site-only and one orphan."""
    targets = [
        ScanTarget(id=_A, key="a", label="Site A", group="Acme", status="complete",
                   origin="https://a.example", entry_urls=["https://a.example/"]),
        ScanTarget(id=_B, key="b", label="Site B", group="Acme", status="partial",
                   origin="https://b.example", entry_urls=["https://b.example/app"],
                   final_urls=["https://b.example/home"]),
    ]
    contexts = [
        {"target_id": _A, "load_context": "https://a.example/", "initiator": "", "is_first_party": True},
        {"target_id": _B, "load_context": "https://b.example/app", "initiator": "", "is_first_party": True},
    ]
    shared = _finding("shared", Category.ENDPOINT, "api_endpoint", "/api/x",
                      metadata={"method": "GET", "target_contexts": contexts})
    shared.target_ids = [_A, _B]
    site_b = _finding("site-b", Category.ENDPOINT, "api_endpoint", "api/y", metadata={"method": "POST"})
    site_b.target_ids = [_B]
    absolute = _finding("absolute", Category.ENDPOINT, "api_endpoint", "https://a.example/api/x",
                        metadata={"method": "GET"})
    absolute.target_ids = [_A]
    orphan = _finding("orphan", Category.ENDPOINT, "api_endpoint", "/api/z", metadata={"method": "GET"})
    return Report(
        id="two-sites", job_id="job", seed_urls=["https://a.example/", "https://b.example/app"],
        targets=targets, findings=[shared, site_b, absolute, orphan],
        assets=[JSAsset(url="https://a.example/app.js", content_hash="a" * 64,
                        target_ids=[_A, _B], first_party_target_ids=[_A])],
    )


def _routes(api_map: dict, domain: str) -> dict:
    return api_map[domain]["routes"]["api"]["children"]


def test_view_model_target_fields_are_the_core_rollups():
    report = report_with_targets()
    # The packaged renderers supply the snapshot's secret groups, as target_rollups uses them.
    model = native.build_view_model(report, secret_group_refs=secret_group_refs(report))
    core = target_rollups(report)
    assert model["schema"] == 2
    assert model["targets"] == [t.model_dump(mode="json", exclude_none=True) for t in report.targets]
    assert model["rollups_by_target"] == {**core["targets"], UNATTRIBUTED: core["unattributed"]}
    assert model["rollups_by_group"] == core["groups"]
    summary = TargetRollups(report)
    expected_facet: dict[str, list[int]] = {tid: [] for tid in summary.coverage}
    for ordinal, finding in enumerate(report.findings):
        for tid in summary.members(finding.target_ids):
            expected_facet[tid].append(ordinal)
    assert model["facets"]["target"] == expected_facet
    assert model["coverage_by_target"] == summary.coverage
    assert UNATTRIBUTED in model["facets"]["target"]


def test_legacy_report_keeps_schema_one_without_target_fields():
    report = _rich_report()[0]
    model = native.build_view_model(report)
    assert model["schema"] == 1
    assert not set(_TARGET_FIELDS) & set(model)
    assert "target" not in model["facets"]
    assert "target_hosts" not in model["static_runtime"]
    rows = [row for status in ("both", "declared_only", "observed_only", "not_measured")
            for row in model["static_runtime"][status]]
    assert rows and all("target_ids" not in row for row in rows)
    assert "target_ids" not in json.dumps(model["api_map"])


def _model_island(html: str) -> dict:
    marker = '<script id="bundleInspector-dashboard-model" type="application/json">'
    start = html.index(marker) + len(marker)
    return json.loads(html[start:html.index("</script>", start)])


def test_legacy_dashboard_html_carries_no_target_data():
    model = _model_island(DashboardReporter().generate(_rich_report()[0]))
    assert model["schema"] == 1
    assert not set(_TARGET_FIELDS) & set(model)
    assert "target" not in model["facets"]
    for section in ("api_map", "static_runtime", "facets"):
        assert "target_ids" not in json.dumps(model[section])
        assert "target_hosts" not in json.dumps(model[section])


def test_relative_endpoints_are_placed_under_each_requesting_site():
    report = _two_site_report()
    expected = _expected_graphs(report)
    api_map = expected["api_map"]
    assert set(api_map) == {"(relative)", "a.example", "b.example"}
    assert _routes(api_map, "a.example")["x"]["finding_indexes"] == [0, 2]
    assert _routes(api_map, "a.example")["x"]["target_ids"] == [_A]
    assert _routes(api_map, "b.example")["x"]["finding_indexes"] == [0]
    assert _routes(api_map, "b.example")["x"]["target_ids"] == [_B]
    assert _routes(api_map, "b.example")["y"]["target_ids"] == [_B]
    assert api_map["b.example"]["base_url"] == "https://b.example"
    assert _routes(api_map, "(relative)")["z"]["finding_indexes"] == [3]
    assert "target_ids" not in _routes(api_map, "(relative)")["z"]

    runtime = expected["static_runtime"]
    rows = {row["identity"]: row for row in runtime["not_measured"]}
    assert set(rows) == {
        "GET /api/z", "GET https://a.example:443/api/x", "GET https://b.example:443/api/x",
        "POST https://b.example:443/api/y",
    }
    assert rows["GET https://a.example:443/api/x"]["declared_indexes"] == [0, 2]
    assert rows["GET https://b.example:443/api/x"]["target_ids"] == [_B]
    assert rows["GET /api/z"]["target_ids"] == []
    assert runtime["target_hosts"] == {_A: ["https://a.example:443"], _B: ["https://b.example:443"]}


def test_single_target_and_legacy_placement_is_unchanged():
    report = _two_site_report()
    legacy = report.model_copy(update={"targets": []}, deep=True)
    for finding in legacy.findings:
        finding.target_ids = []
    api_map = _expected_graphs(legacy)["api_map"]
    assert set(api_map) == {"(relative)", "a.example"}
    assert set(_routes(api_map, "(relative)")) == {"x", "y", "z"}
    assert "target_ids" not in json.dumps(api_map)
    runtime = _expected_graphs(legacy)["static_runtime"]
    assert "target_hosts" not in runtime
    assert all("target_ids" not in row for row in runtime["not_measured"])


@pytest.mark.parametrize("report_factory", [_two_site_report, report_with_targets])
def test_indexed_graphs_match_in_memory_builder_with_targets(report_factory):
    report = report_factory()
    expected = _expected_graphs(report)
    with HTMLIndex() as index:
        actual = _build_graphs(index, report)
        index.finish()
        assert _encoded(actual) == _encoded(expected)


@pytest.mark.parametrize("kind", ["html-en", "html-ko"])
@pytest.mark.parametrize("report_factory", [_two_site_report, report_with_targets])
def test_record_renderer_matches_native_dashboard_for_multi_target_reports(tmp_path, kind, report_factory):
    report = report_factory()
    reporter, render = _renderer(kind)
    expected = reporter.generate(report)
    with ExitStack() as resources:
        source, _ = _source(report, tmp_path, resources)
        assert "".join(render(source)) == expected
    assert _model_island(expected)["schema"] == 2


def test_target_catalog_keys_are_paired_and_dynamic_statuses_registered():
    catalogs = load_dashboard_catalogs()
    used = dashboard_js_message_keys()
    statuses = {f"targets.status.{value}" for value in ("complete", "partial", "failed", "blocked", "skipped")}
    assert statuses | {"nav.targets"} <= used
    target_keys = {key for key in catalogs["en"] if key.startswith(("targets.", "nav.targets", "field.targets"))}
    assert statuses <= target_keys
    assert target_keys == {key for key in catalogs["ko"] if key.startswith(("targets.", "nav.targets", "field.targets"))}
    assert not any(key.startswith("target.") for key in catalogs["en"])
