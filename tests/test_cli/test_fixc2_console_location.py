"""FIX-C2 cross-WP (cli.py): the console names the strongest copy of analysed-once content.

Byte-identical files are analysed once; the context filter records the strongest location (a
non-test copy when one exists) as ``metadata["strongest_content_location"]``. Both console
formatters (findings table and one-line summary) show that file; a finding without the key keeps
its evidence location. Credential-shaped values are synthetic fixtures assembled from fragments.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.config import Config
from bundleInspector.core.dedup import STRONGEST_CONTENT_LOCATION_METADATA_KEY
from bundleInspector.correlator.api_map import build_api_map
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_AWS_KEY_ID = "AKIA" + "4HXQ7TZPLM2N8RWK"
_STRIPE_LIVE = "sk" + "_live_" + "51Mz3kLQ8hRt7Yb2VxNcP4sDf9GjKw6Ea"
_TEST_URL = "file:///repo/__tests__/creds.test.js"
_SRC_URL = "file:///repo/src/config.js"


def _finding(metadata: dict[str, object] | None = None, *, file_url: str = _TEST_URL) -> Finding:
    return Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        title="Hardcoded Aws Access Key",
        evidence=Evidence(file_url=file_url, file_hash="h", line=7),
        extracted_value=_AWS_KEY_ID,
        value_type="aws_access_key",
        metadata=dict(metadata or {}),
    )


def test_metadata_key_is_the_context_filter_contract() -> None:
    assert STRONGEST_CONTENT_LOCATION_METADATA_KEY == "strongest_content_location"


def test_both_console_formatters_show_the_strongest_copy() -> None:
    finding = _finding({STRONGEST_CONTENT_LOCATION_METADATA_KEY: _SRC_URL})

    _risk, _type, _cell, location = cli_module._finding_row(finding)

    assert location == "config.js:7"
    assert cli_module._format_cli_finding_line(finding).endswith("@ config.js:7")


@pytest.mark.parametrize(
    "metadata",
    [None, {STRONGEST_CONTENT_LOCATION_METADATA_KEY: ""}, {STRONGEST_CONTENT_LOCATION_METADATA_KEY: 7}],
)
def test_without_a_valid_strongest_location_the_evidence_location_is_shown(
    metadata: dict[str, object] | None,
) -> None:
    finding = _finding(metadata)

    assert cli_module._finding_row(finding)[3] == "creds.test.js:7"
    assert cli_module._format_cli_finding_line(finding).endswith("@ creds.test.js:7")


@pytest.mark.parametrize("strongest", [None, _SRC_URL])
def test_the_line_counts_the_named_file_and_a_source_map_names_the_original(strongest: str | None) -> None:
    finding = _finding({STRONGEST_CONTENT_LOCATION_METADATA_KEY: strongest} if strongest else None)
    finding.evidence.original_line, finding.evidence.original_column = 2, 40
    name = "config.js" if strongest else "creds.test.js"
    assert cli_module._finding_row(finding)[3] == f"{name}:2"
    assert cli_module._format_cli_finding_line(finding).endswith(f"@ {name}:2")

    finding.evidence.original_file_url = "webpack:///src/keys.ts"
    finding.evidence.original_line = 31
    assert cli_module._finding_row(finding)[3] == "keys.ts:31"
    assert cli_module._format_cli_finding_line(finding).endswith("@ keys.ts:31")


def test_missing_evidence_url_still_renders_a_placeholder() -> None:
    finding = _finding(file_url="")

    assert cli_module._finding_row(finding)[3] == "?:7"


def test_strongest_location_is_markup_escaped() -> None:
    finding = _finding({STRONGEST_CONTENT_LOCATION_METADATA_KEY: "file:///repo/[bold]x.js"})

    assert cli_module._finding_row(finding)[3] == "\\[bold]x.js:7"


@pytest.mark.asyncio
async def test_local_analyze_console_table_names_the_source_copy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = f'export const cfg={{accessKeyId:"{_AWS_KEY_ID}",stripe:"{_STRIPE_LIVE}"}};\n'
    for relative in ("src/config.js", "__tests__/creds.test.js"):
        path = tmp_path / "repo" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    config = Config(cache_dir=tmp_path / "cache", job_id="console")
    config.ensure_dirs()
    report = await cli_module._run_local_analysis(
        [str(tmp_path / "repo")],
        recursive=True,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )
    assert isinstance(report, Report)

    secrets = [f for f in report.findings if f.category == Category.SECRET]
    assert {f.evidence.file_url.rsplit("/", 1)[-1] for f in secrets} == {"creds.test.js"}
    # The parser read a reflowed copy; the file itself has one line.
    assert max(f.evidence.line for f in secrets) > 1
    rows = {cli_module._finding_row(f)[3] for f in secrets}
    assert rows == {"config.js:1"}
    assert {cli_module._format_cli_finding_line(f).rsplit(" @ ", 1)[1] for f in secrets} == rows

    cli_module.finalize_report_for_output(report)
    output = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=output, width=200, color_system=None))
    cli_module._print_summary(report)
    rendered = output.getvalue()
    assert all(row in rendered for row in rows)
    assert "creds.test.js:" not in rendered


@pytest.mark.asyncio
async def test_every_output_names_one_position_for_one_finding(tmp_path: Path) -> None:
    """The lists of the dashboard and the API map name the place that the finding itself names."""
    lines = (
        f'const base="https://api.example.com/v1",key="{_STRIPE_LIVE}";'
        'fetch(base+"/users",{method:"POST"});',
        'const files="https://media-uploads.s3.amazonaws.com/a.png",host="db.corp.internal";'
        'var send=q?fetch:other;send("/settings/save",{method:"PUT"});',
    )
    path = tmp_path / "repo" / "app.js"
    path.parent.mkdir()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    config = Config(cache_dir=tmp_path / "cache", job_id="places")
    config.ensure_dirs()
    report = await cli_module._run_local_analysis(
        [str(path)], recursive=False, include_json=False, verbose=False, quiet=True, config=config,
    )
    assert isinstance(report, Report)
    assert any(f.evidence.original_line and f.evidence.original_line != f.evidence.line for f in report.findings)
    assert {f.evidence.reported_location[1] for f in report.findings} == {1, 2}

    shown = json.loads(JSONReporter().generate(report))["findings"]
    places = [(f["evidence"]["file_url"], f["evidence"]["line"]) for f in shown]
    model = build_view_model(report)
    rows: list[dict[str, object]] = []

    def collect(value: object) -> None:
        if isinstance(value, dict):
            if "finding_index" in value and "line" in value:
                rows.append(value)
            for item in value.values():
                collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)

    for section in ("catalogs", "secrets", "infrastructure"):
        before = len(rows)
        collect(model[section])
        assert len(rows) > before, section
    assert [(row["file"], row["line"]) for row in rows] == [places[int(str(row["finding_index"]))] for row in rows]

    api_map = build_api_map(report)
    assert [(site.source, site.line) for site in api_map.unverified_request_sites] == [
        places[site.finding_index] for site in api_map.unverified_request_sites
    ] == [(places[0][0], 2)]
    for finding, (_file, line) in zip(report.findings, places, strict=True):
        assert cli_module._finding_row(finding)[3] == f"app.js:{line}"
