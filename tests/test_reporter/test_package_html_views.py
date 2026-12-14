"""Indexed package sections retain the native dashboard's visible semantics."""

import json

import pytest

from bundleInspector.core.report_context import (
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.package_html_views import build_views
from bundleInspector.reporter.prepared_snapshot import secret_group_refs
from bundleInspector.reporter.streaming import ProjectedObject, iter_json_chunks
from bundleInspector.storage.models import Category, Report
from tests.test_reporter.test_spooled_viewmodel import _rich_report


def _encoded(value):
    return "".join(iter_json_chunks(value, ensure_ascii=False))


def _build(index, report, *, locale="en"):
    report.compute_summary()
    counts = {name: len(getattr(report, name)) for name in ("findings", "assets", "correlations", "clusters")}
    header = report.model_copy(deep=True, update={name: [] for name in counts})
    joins = dashboard_join_references(report)

    def records(kind):
        for record in getattr(report, kind):
            yield record.model_copy(deep=True)

    return build_views(
        index, header, records=records, counts=counts,
        finding_ref_at=lambda ordinal: joins.finding_refs[ordinal] if joins else None,
        analysis_ref=joins.analysis_ref if joins else None, default_locale=locale,
    )


def _expected(report, locale="en"):
    return native.build_view_model(report, secret_group_refs=secret_group_refs(report), default_locale=locale)


def _assert_owned_sections(actual, expected):
    for section, value in actual.items():
        assert _encoded(value) == _encoded(expected[section]), section


@pytest.mark.parametrize("kind", ["empty", "rich"])
@pytest.mark.parametrize("locale", ["en", "ko"])
def test_indexed_sections_match_native_serialization(kind, locale):
    report = _rich_report()[0] if kind == "rich" else Report(id="empty", job_id="job")
    expected = _expected(report, locale)
    with HTMLIndex() as index:
        actual = _build(index, report, locale=locale)
        index.finish()
        _assert_owned_sections(actual, expected)
        _assert_owned_sections(actual, expected)
        assert isinstance(actual["fragments"], ProjectedObject)
        assert list.__len__(actual["finding_groups"]["group_ids"]) == 0
        if kind == "rich":
            assert actual["fragments"]["2"]["group_id"] == actual["fragments"]["3"]["group_id"]


def test_grouping_preserves_public_duplicates_available_secret_equality_and_tag_duplicates():
    report, _ = _rich_report()
    endpoint = report.findings[0]
    endpoint.tags = ["runtime-observed", "runtime-observed"]
    endpoint.metadata["confirmed"] = True
    duplicate = endpoint.model_copy(deep=True)
    duplicate.id = endpoint.id  # Duplicate IDs do not alter occurrence membership.
    report.findings.insert(1, duplicate)
    for finding in report.findings:
        if finding.category == Category.SECRET:
            finding.extracted_value = "already-public-placeholder"
            finding.masked_value = None
    provision_dashboard_join_context(report)
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        _assert_owned_sections(actual, expected)
        assert list(actual["facets"]["tag"]["runtime-observed"]) == [0, 0, 1, 1]
        assert actual["fragments"]["0"]["group_occurrence_count"] == 2
        assert actual["fragments"]["3"]["group_id"] == actual["fragments"]["4"]["group_id"]


def test_catalog_error_keeps_partial_prefix_and_other_sections_continue():
    report, _ = _rich_report()
    broken = report.findings[0].model_copy(deep=True)
    broken.id = "malformed-graphql"
    broken.value_type = "graphql_operation"
    broken.metadata = {"fields": 7}
    later = report.findings[0].model_copy(deep=True)
    later.id = "later-endpoint"
    later.extracted_value = "https://example.test/later"
    report.findings.insert(1, broken)
    report.findings.append(later)
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        _assert_owned_sections(actual, expected)
        assert len(actual["catalogs"]["endpoints"]) == 1
        assert len(actual["search_index"]) == len(report.findings) + len(report.assets)
        assert actual["derived_errors"] == [
            error for error in expected["derived_errors"] if error["component"] == "catalogs"
        ]


def test_catalog_secret_infrastructure_branches_keep_global_ordinals():
    report, _ = _rich_report()
    template = report.findings[0]
    additions = (
        (Category.ENDPOINT, "client_route", "/admin", {"framework": "react", "dormant": True}),
        (Category.ENDPOINT, "graphql_operation", "query Viewer", {"fields": ["viewer"], "operation_type": "query"}),
        (Category.ENDPOINT, "websocket_url", "wss://example.test/ws", {"protocol": "wss"}),
        (Category.ENDPOINT, "ws_message", "ping", {"message_key": "event"}),
        (Category.DEBUG, "debug_logging", "debug", {}),
        (Category.DOMAIN, "private_ip", "10.0.0.1", {}),
        (Category.DOMAIN, "internal_domain", "internal.example.test", {}),
        (Category.DOMAIN, "cloud_metadata_ip", "169.254.169.254", {}),
        (Category.CONFIG, "s3_bucket", "fixture-bucket", {"bucket": "fixture-bucket"}),
        (Category.FLAG, "config_endpoint", "enable-feature", {"client_side_gated": True}),
        (Category.SECRET, "potential_secret", "[REDACTED]", {"entropy": 3.8}),
        (Category.SECRET, "aws_access_key", "[REDACTED]", {"provider": "aws"}),
    )
    for ordinal, (category, value_type, value, metadata) in enumerate(additions):
        finding = template.model_copy(deep=True)
        finding.id = f"section-{ordinal}"
        finding.category = category
        finding.value_type = value_type
        finding.extracted_value = value
        finding.masked_value = value if category == Category.SECRET else None
        finding.metadata = metadata
        finding.tags = []
        report.findings.append(finding)
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        _assert_owned_sections(actual, expected)
        assert actual["catalogs"]["routes"][0]["finding_index"] == 4
        assert actual["catalogs"]["realtime"]["graphql"][0]["finding_index"] == 5
        assert actual["secrets"]["generic"][0]["finding_index"] == 14
        assert actual["infrastructure"]["private"][0]["finding_index"] == 9


def test_large_group_and_facet_members_are_nested_lazy_views():
    report, _ = _rich_report()
    endpoint = report.findings[0]
    report.findings = [endpoint.model_copy(deep=True) for _ in range(128)]
    report.correlations = []
    report.clusters = []
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        _assert_owned_sections(actual, expected)
        members = actual["facets"]["category"]["endpoint"]
        assert len(members) == 128 and list.__len__(members) == 0
        assert isinstance(actual["facets"]["category"], ProjectedObject)
        assert actual["finding_groups"]["occurrence_counts"][0] == 128
        first = actual["fragments"]["0"]
        first["snippet_html"] = "consumer mutation"
        assert actual["fragments"]["0"]["snippet_html"] != "consumer mutation"


def test_index_write_failure_is_not_a_derived_error(monkeypatch):
    report, _ = _rich_report()
    with HTMLIndex() as index:
        execute = index.execute

        def failed_write(statement, parameters=()):
            if statement.startswith("INSERT INTO html_view_rows"):
                raise OSError("disposable index write failed")
            return execute(statement, parameters)

        monkeypatch.setattr(index, "execute", failed_write)
        with pytest.raises(OSError, match="disposable index write failed"):
            _build(index, report)


def test_facet_string_identity_handles_nul_and_surrogate_code_points():
    report, _ = _rich_report()
    report.findings = report.findings[:1]
    report.findings[0].value_type = "opaque\x00\ud800"
    report.correlations = []
    report.clusters = []
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        _assert_owned_sections(actual, expected)
        assert list(actual["facets"]["value_type"]) == ["opaque\x00\ud800"]
        assert json.loads(_encoded(actual["finding_groups"])) == json.loads(_encoded(expected["finding_groups"]))


@pytest.mark.parametrize("locale", ["en", "ko"])
def test_indexed_request_fragments_and_base_url_catalog_match_native_bytes(locale):
    from tests.test_reporter.test_dashboard_reporter import request_surface_report

    report = request_surface_report()
    expected = _expected(report, locale)
    with HTMLIndex() as index:
        actual = _build(index, report, locale=locale)
        index.finish()
        _assert_owned_sections(actual, expected)
        assert _encoded(actual["fragments"]["0"]["request"]) == _encoded(
            expected["fragments"]["0"]["request"]
        )
        assert actual["fragments"]["2"]["request"]["formats_omitted"] is True
        assert _encoded(actual["catalogs"]["base_urls"]) == _encoded(expected["catalogs"]["base_urls"])
        assert len(actual["catalogs"]["base_urls"]) == 1
