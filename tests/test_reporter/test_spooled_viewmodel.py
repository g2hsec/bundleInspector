"""Native fragment spooling preserves dashboard projections and fails closed."""

import json
from types import SimpleNamespace

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter import dashboard_viewmodel as viewmodel
from bundleInspector.reporter.fragment_spool import (
    FragmentSpool,
    FragmentSpoolIntegrityError,
    FragmentSpoolLimitError,
    FragmentSpoolUnsupported,
)
from bundleInspector.reporter.prepared_snapshot import secret_group_refs
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.streaming import ProjectedObject, iter_json_chunks
from bundleInspector.storage.models import Cluster, Confidence, Correlation, EdgeType, Report
from tests.test_reporter.test_renderer_streaming import _report


def _rich_report():
    report = _report(2)
    endpoint = report.findings[0]
    endpoint.value_type = "api_endpoint"
    endpoint.extracted_value = "https://example.test/api/users"
    endpoint.metadata["request_contract"] = {
        "method": "POST",
        "url": endpoint.extracted_value,
        "headers": {"Content-Type": "application/json"},
        "body": {"kind": "json", "shape": {"name": "string"}},
    }
    secret = report.findings[-1]
    secret.value_type = "stripe_secret_key"
    duplicate = secret.model_copy(deep=True)
    duplicate.id = "secret-copy"
    duplicate.evidence.line = 8
    report.findings.append(duplicate)
    report.correlations = [Correlation(
        id="edge", edge_type=EdgeType.SAME_FILE,
        source_finding_id=endpoint.id, target_finding_id=report.findings[1].id,
        confidence=Confidence.HIGH, reasoning="Same analyzed asset",
    )]
    report.clusters = [Cluster(
        id="cluster", name="Shared bundle", finding_ids=[endpoint.id, secret.id],
    )]
    groups = secret_group_refs(report)
    provision_dashboard_join_context(report)
    return sanitize_report_copy(report, honor_existing_mask=False), groups


def _encoded(model):
    return "".join(iter_json_chunks(model, ensure_ascii=False))


@pytest.mark.parametrize("kind", ["empty", "rich"])
@pytest.mark.parametrize("locale", ["en", "ko"])
def test_spooled_model_matches_public_model_bytes_and_semantics(kind, locale):
    report, groups = (
        _rich_report() if kind == "rich" else (Report(id="empty", job_id="job"), {})
    )
    before = report.model_dump()
    options = {"secret_group_refs": groups, "default_locale": locale}
    expected = viewmodel.build_view_model(report, **options)
    assert type(expected["fragments"]) is dict

    with FragmentSpool() as spool:
        actual = viewmodel._build_spooled_view_model(report, spool, **options)
        assert actual["fragments"] is spool.view
        encoded = _encoded(actual)
        assert encoded == _encoded(expected)
        assert _encoded(actual) == encoded
        decoded = json.loads(encoded)
        assert decoded["i18n"]["default_locale"] == locale
        assert len(decoded["fragments"]) == len(report.findings)
        if kind == "rich":
            assert decoded["meta"]["ai_analysis_ref"].startswith("dashboard-analysis-")
            assert all(
                fragment["ai_finding_ref"].startswith("dashboard-finding-")
                for fragment in decoded["fragments"].values()
            )
            assert decoded["fragments"]["2"]["group_id"] == decoded["fragments"]["3"]["group_id"]
            assert decoded["fragments"]["2"]["group_occurrence_count"] == 2
            assert decoded["fragments"]["0"]["request"]["source"] == "request_contract"
            assert decoded["graph"]["edges"] and decoded["graph"]["clusters"]
            assert decoded["coverage"]["errors"] == report.errors
            assert decoded["coverage"]["warnings"] == report.warnings
        else:
            assert decoded["fragments"] == {}
    assert report.model_dump() == before


def test_spooled_fragments_are_fresh_reads_without_retained_mutable_aliases():
    report, groups = _rich_report()
    expected = viewmodel.build_view_model(report, secret_group_refs=groups)
    with FragmentSpool() as spool:
        model = viewmodel._build_spooled_view_model(report, spool, secret_group_refs=groups)
        fragments = model["fragments"]
        assert fragments is spool.view
        assert isinstance(fragments, ProjectedObject) and not isinstance(fragments, dict)
        assert list(fragments) == [str(index) for index in range(len(report.findings))]
        first = fragments["0"]
        second = fragments["0"]
        assert first == second and first is not second
        first["why"] = "changed decoded copy"
        first["flow"].append({"changed": True})
        first["request"]["method"] = "changed decoded request"
        assert fragments["0"] == second
        assert second["request"]["method"] == model["catalogs"]["endpoints"][0]["method"]
        assert _encoded(model) == _encoded(expected)


@pytest.mark.parametrize("customization", ["sink", "report", "helper"])
def test_private_builder_rejects_non_native_inputs_before_using_them(monkeypatch, customization):
    report = Report(id="native", job_id="job")

    def forbidden(*_args, **_kwargs):
        pytest.fail("unsupported private view-model input was invoked")

    with FragmentSpool() as spool:
        sink = spool
        if customization == "sink":
            sink = SimpleNamespace(append=forbidden, seal=forbidden, view={})
        elif customization == "report":
            class CustomReport(Report):
                pass

            report = CustomReport(id="custom", job_id="job")
        else:
            monkeypatch.setattr(viewmodel, "_build_facets_and_fragments", forbidden)
        with pytest.raises(FragmentSpoolUnsupported):
            viewmodel._build_spooled_view_model(report, sink)


@pytest.mark.parametrize("limit", ["max_bytes", "max_record_bytes"])
def test_private_builder_propagates_fragment_limits(limit):
    report, groups = _rich_report()
    with FragmentSpool(**{limit: 1}) as spool:
        with pytest.raises(FragmentSpoolLimitError):
            viewmodel._build_spooled_view_model(report, spool, secret_group_refs=groups)


@pytest.mark.parametrize("error_type", [FragmentSpoolIntegrityError, OSError])
def test_fragment_read_failure_is_not_downgraded_to_derived_error(monkeypatch, error_type):
    report, groups = _rich_report()
    failure = error_type("private fragment read failed")
    calls = []

    def failed_get(_self, key, *_default):
        calls.append(key)
        raise failure

    with FragmentSpool() as spool:
        for name in ("get", "__getitem__"):
            monkeypatch.setattr(type(spool.view), name, failed_get)
        with pytest.raises(error_type) as caught:
            viewmodel._build_spooled_view_model(report, spool, secret_group_refs=groups)
        assert caught.value is failure
        assert calls == ["0"]


def test_the_catalogs_need_no_fragment_of_the_spool(monkeypatch):
    report, groups = _rich_report()
    with FragmentSpool() as spool:
        for name in ("get", "__getitem__"):
            monkeypatch.setattr(type(spool.view), name, lambda *_args: pytest.fail("a fragment was read back"))
        model = viewmodel._build_spooled_view_model(
            report, spool, secret_group_refs=groups, defer_size_measurement=True,
        )
        assert [item["method"] for item in model["catalogs"]["endpoints"]] == ["POST"]
