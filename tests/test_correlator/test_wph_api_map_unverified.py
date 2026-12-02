"""WP-H OUT-04: unverified request sites form a separate api-map section."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.correlator.api_map import (
    UNVERIFIED_SECTION_TITLE,
    APIMapBuilder,
    build_api_map,
)
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _finding(
    value: str,
    value_type: str,
    *,
    metadata: dict[str, object] | None = None,
    line: int = 1,
    file_url: str = "https://app.example/static/app.js",
) -> Finding:
    return Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.LOW if value_type == "request_site_candidate" else Confidence.HIGH,
        title="t",
        evidence=Evidence(file_url=file_url, file_hash="h", line=line),
        extracted_value=value,
        value_type=value_type,
        metadata=metadata or {},
    )


def _candidate(value: str, method: str | None = "POST", *, family: str | None = "xhr",
               line: int = 1) -> Finding:
    metadata: dict[str, object] = {}
    if method is not None:
        metadata["expected_method"] = method
    if family is not None:
        metadata["request_family"] = family
    return _finding(value, "request_site_candidate", metadata=metadata, line=line)


def _endpoint(value: str, method: str = "GET") -> Finding:
    return _finding(value, "api_endpoint", metadata={"method": method})


def test_candidates_are_listed_separately_and_never_enter_the_route_tree() -> None:
    replayable = [_endpoint("/api/users"), _endpoint("/api/orders", "POST")]
    candidates = [_candidate("/api/internal/settings", "PUT", line=26),
                  _candidate("${dynamic}", "UNKNOWN", line=9)]

    with_candidates = APIMapBuilder()
    with_candidates.build(Report(findings=[*replayable, *candidates]))
    without = APIMapBuilder()
    without.build(Report(findings=replayable))

    assert with_candidates.to_json() == without.to_json()
    assert "internal" not in json.loads(with_candidates.to_json())["(relative)"]["routes"]["api"][
        "children"
    ]
    document = json.loads(with_candidates.unverified_to_json())
    assert document["section"] == "unverified_request_sites"
    assert document["total"] == 2
    assert document["request_sites"] == [
        {"method": "UNKNOWN", "url": "${dynamic}", "request_family": "xhr",
         "source": "https://app.example/static/app.js", "line": 9},
        {"method": "PUT", "url": "/api/internal/settings", "request_family": "xhr",
         "source": "https://app.example/static/app.js", "line": 26},
    ]


def test_same_url_as_candidate_and_endpoint_stays_in_both_lanes_without_mixing() -> None:
    builder = build_api_map(Report(findings=[_endpoint("/api/items", "GET"),
                                             _candidate("/api/items", "POST")]))

    leaf = json.loads(builder.to_json())["(relative)"]["routes"]["api"]["children"]["items"]
    assert leaf["methods"] == ["GET"]
    assert [(site.method, site.url) for site in builder.unverified_request_sites] == [
        ("POST", "/api/items"),
    ]


def test_missing_method_and_family_are_explicit_and_lowercase_methods_normalized() -> None:
    builder = build_api_map(Report(findings=[
        _candidate("/a", None, family=None), _candidate("/b", "  patch "), _candidate("", "POST"),
    ]))

    assert [(site.url, site.method, site.request_family)
            for site in builder.unverified_request_sites] == [
        ("/a", "UNKNOWN", "unknown"), ("/b", "PATCH", "xhr"),
    ]


def test_duplicate_sites_collapse_and_order_is_input_independent() -> None:
    findings = [_candidate("/z", "POST", line=3), _candidate("/a", "GET", line=2),
                _candidate("/z", "POST", line=3), _candidate("/a", "DELETE", line=2)]
    forward = build_api_map(Report(findings=findings))
    backward = build_api_map(Report(findings=list(reversed(findings))))

    expected = [("/a", "DELETE"), ("/a", "GET"), ("/z", "POST")]
    assert [(s.url, s.method) for s in forward.unverified_request_sites] == expected
    assert [(s.url, s.method) for s in backward.unverified_request_sites] == expected
    assert forward.unverified_to_json() == backward.unverified_to_json()


def test_finding_indexes_are_opt_in_for_the_unverified_section() -> None:
    report = Report(findings=[_endpoint("/api/x"), _candidate("/api/y")])

    default = json.loads(build_api_map(report).unverified_to_json())
    indexed = json.loads(build_api_map(report, include_finding_indexes=True).unverified_to_json())

    assert "finding_index" not in default["request_sites"][0]
    assert indexed["request_sites"][0]["finding_index"] == 1


@pytest.mark.parametrize("value_type", ["api_path", "full_url", "client_route", "route_path",
                                        "websocket_url", "dynamic_import"])
def test_other_endpoint_lanes_are_not_listed_as_unverified_request_sites(value_type: str) -> None:
    builder = build_api_map(Report(findings=[_finding("/api/x", value_type)]))
    assert builder.unverified_request_sites == []
    assert json.loads(builder.unverified_to_json())["total"] == 0


def test_non_endpoint_category_with_candidate_value_type_is_ignored() -> None:
    finding = _candidate("/api/x")
    finding.category = Category.SINK
    assert build_api_map(Report(findings=[finding])).unverified_request_sites == []


def test_tree_appends_a_separately_headed_section_only_when_sites_exist() -> None:
    replayable = [_endpoint("/api/users")]
    plain = build_api_map(Report(findings=replayable)).to_tree_string()
    mixed = build_api_map(Report(findings=[*replayable, _candidate("/api/internal", "PUT")]))
    tree = mixed.to_tree_string()

    assert UNVERIFIED_SECTION_TITLE not in plain
    assert tree.startswith(plain)
    section = tree[len(plain):]
    # A blank line separates the route tree from the unverified section.
    assert section.startswith(f"\n{UNVERIFIED_SECTION_TITLE} (1) -- ")
    assert "└── [PUT] /api/internal  (xhr @ app.js:1)" in section


def test_dashboard_api_map_stays_the_replayable_route_tree() -> None:
    report = Report(findings=[_endpoint("/api/users"), _candidate("/api/internal", "PUT")])

    model = build_view_model(report)

    assert set(model["api_map"]) == {"(relative)"}
    assert "internal" not in json.dumps(model["api_map"])


def test_cli_publishes_the_separate_document_and_escapes_console_markup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    published: dict[str, str] = {}
    monkeypatch.setattr(cli_module, "atomic_publish_text",
                        lambda path, payload: published.__setitem__(Path(path).name, payload))
    buffer = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=buffer, width=200, color_system=None))
    report = Report(findings=[_endpoint("/api/users"), _candidate("/api/[bold]x[/bold]", "POST")])

    cli_module._generate_api_map(report, tmp_path / "report.json", quiet=False)

    assert set(published) == {"api_map.json", "api_map_unverified.json", "api_map.txt"}
    assert json.loads(published["api_map_unverified.json"])["request_sites"][0]["url"] == (
        "/api/[bold]x[/bold]"
    )
    output = buffer.getvalue()
    assert "+ 1 unverified request site(s)" in output
    assert "[POST] /api/[bold]x[/bold]" in output
