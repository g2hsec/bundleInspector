"""F09 server information in the dashboard's view model: one section, the same in every builder."""

from __future__ import annotations

import json
from contextlib import ExitStack
from typing import Any, get_args

import pytest

from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.dashboard_i18n import (
    dashboard_js_message_keys,
    load_dashboard_catalogs,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.package_html import _FIELD_ORDER
from bundleInspector.storage import models
from bundleInspector.storage.models import Report, ServerInfoReport
from tests.fixtures.server_info import panel_domains, panel_server_info
from tests.test_reporter.test_dashboard_targets import _A, _B, _model_island, _two_site_report
from tests.test_reporter.test_spooled_command_renderers import _renderer, _source
from tests.test_reporter.test_spooled_viewmodel import _rich_report

SERVER_KEYS = ("server.", "aria.server_", "nav.server")


def _single(info: ServerInfoReport | None) -> Report:
    report = _rich_report()[0]
    report.server_info = info
    return report


def _multi(info: ServerInfoReport | None) -> Report:
    report = _two_site_report()
    report.server_info = info
    return report


STATES: dict[str, dict[str, Any]] = {
    "collected": {}, "partial": {"state": "partial", "reason_code": "evidence_limit"},
    "domains": panel_domains(), "nothing": {"hosts": [], "counts": {"responses": 4}},
    "not_collected": {"state": "not_collected", "reason_code": "disabled", "hosts": [], "counts": {}},
}


def test_the_section_counts_and_indexes_hosts() -> None:
    section = native.build_view_model(_multi(panel_server_info((_A, _B), **STATES["partial"])))["server_info"]
    assert (section["state"], section["reason_code"]) == ("partial", "evidence_limit")
    assert section["counts"] == {"hosts": 5, "products": 11, "evidence": 17, "probe_requests": 3}
    assert section["levels"] == {"confirmed": 1, "high": 5, "medium": 2, "low": 3}
    assert section["by_target"] == {_A: [0, 4], _B: [1, 2]}, "a host without a target is in no list"
    facets = section["facets"]
    assert facets["product"]["nginx"] == [0, 2] and facets["level"]["high"] == [0, 1, 3]
    assert facets["category"]["waf"] == [0, 2]
    assert facets["note"] == {"declared_contradicted": [1], "origin_hidden": [3]}
    assert "onerror" not in json.dumps(section), "nothing a server sent is in the section"


@pytest.mark.parametrize("kind", ["html-en", "html-ko"])
@pytest.mark.parametrize("make", [_single, _multi])
@pytest.mark.parametrize("state", STATES)
def test_saved_and_live_reports_give_the_same_page(tmp_path: Any, kind: str, make: Any, state: str) -> None:
    report = make(panel_server_info((_A, _B) if make is _multi else (), **STATES[state]))
    reporter, render = _renderer(kind)
    expected = reporter.generate(report)
    with ExitStack() as resources:
        source, _ = _source(report, tmp_path, resources)
        assert "".join(render(source)) == expected
    model = _model_island(expected)
    assert model["server_info"]["state"] == report.server_info.state
    # The record renderer writes the fields in this order; a missing name drops the section in silence.
    order = list(model)
    assert _FIELD_ORDER.index("server_info") > _FIELD_ORDER.index("coverage_run_wide")
    assert [name for name in _FIELD_ORDER if name in model] == [name for name in order if name in _FIELD_ORDER]


@pytest.mark.parametrize("make", [_single, _multi])
def test_a_section_that_cannot_be_built_is_reported_in_the_same_way(tmp_path: Any, make: Any) -> None:
    info = panel_server_info()
    # A value outside the closed set gets past the model only without validation.
    info.hosts[0].products[0].level = "certain"  # type: ignore[assignment]
    report = make(info)
    errors: list[dict[str, str]] = []
    section = native._build_server_info(report, errors)
    assert section is not None and section["state"] == "error" and section["counts"]["products"] == 0
    assert section["by_target"] == {} and not any(section["facets"].values())
    assert [error["component"] for error in errors] == ["server_info"]
    model = native.build_view_model(report)
    assert model["server_info"] == section and model["derived_errors"] == errors


def test_a_report_without_the_section_is_unchanged() -> None:
    for report in (_single(None), _multi(None)):
        assert "server_info" not in native.build_view_model(report)
        assert "server_info" not in _model_island(DashboardReporter().generate(report))
        assert "server_info" not in json.loads(JSONReporter().generate(report))


def test_the_public_view_says_that_the_section_is_withheld() -> None:
    withheld = native.build_view_model(_single(panel_server_info()))["access_scope"]["withheld_classes"]
    assert any("server information" in entry for entry in withheld)


def test_every_closed_value_has_a_text_in_both_languages() -> None:
    catalogs = load_dashboard_catalogs()
    keys = {locale: {key for key in catalog if key.startswith(SERVER_KEYS)} for locale, catalog in catalogs.items()}
    assert keys["en"] == keys["ko"] and len(keys["en"]) == 235
    assert keys["en"] <= dashboard_js_message_keys()
    for namespace, name in {
        "category": "ServerCategory", "layer": "ServerLayer", "level": "ServerLevel", "level_meaning": "ServerLevel",
        "note": "ServerNote", "reason": "ServerInfoReason", "family": "ServerEvidenceFamily", "kind": "ServerEvidenceKind",
        "probe": "ServerProbeGroup", "outcome": "ServerProbeOutcome", "takeover_state": "ServerTakeoverState",
        "dmarc_issue": "ServerDmarcIssue", "candidate_source": "OriginCandidateSource",
        "candidate_outcome": "OriginCandidateOutcome",
    }.items():
        values = {key.removeprefix(f"server.{namespace}.") for key in keys["en"] if key.startswith(f"server.{namespace}.")}
        assert values == set(get_args(getattr(models, name))), namespace
    for key in keys["en"]:
        assert catalogs["ko"][key] and catalogs["en"][key], key
