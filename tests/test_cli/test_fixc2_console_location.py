"""FIX-C2 cross-WP (cli.py): the console names the strongest copy of analysed-once content.

Byte-identical files are analysed once; the context filter records the strongest location (a
non-test copy when one exists) as ``metadata["strongest_content_location"]``. Both console
formatters (findings table and one-line summary) show that file; a finding without the key keeps
its evidence location. Credential-shaped values are synthetic fixtures assembled from fragments.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.config import Config
from bundleInspector.core.dedup import STRONGEST_CONTENT_LOCATION_METADATA_KEY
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
    # The CLI reports beautified line numbers; every copy has the same bytes, so the same lines.
    rows = {cli_module._finding_row(f)[3] for f in secrets}
    assert {row.rsplit(":", 1)[0] for row in rows} == {"config.js"}
    assert rows == {f"config.js:{f.evidence.line}" for f in secrets}
    assert {cli_module._format_cli_finding_line(f).rsplit(" @ ", 1)[1] for f in secrets} == rows

    cli_module.finalize_report_for_output(report)
    output = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=output, width=200, color_system=None))
    cli_module._print_summary(report)
    rendered = output.getvalue()
    assert all(row in rendered for row in rows)
    assert "creds.test.js:" not in rendered
