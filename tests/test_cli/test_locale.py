"""CLI/config precedence for dashboard presentation locales."""

from __future__ import annotations

import json
import re
from pathlib import Path

from click import Command, Context
from click.core import ParameterSource
from click.testing import CliRunner

from bundleInspector.cli import _build_config, _build_local_config, _build_reporter, main
from bundleInspector.config import Config
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.storage.models import Report

_MODEL_RE = re.compile(
    r'<script id="bundleInspector-dashboard-model" type="application/json">(.*?)</script>',
    re.DOTALL,
)


def _context(*supplied: str) -> Context:
    context = Context(Command("locale-test"))
    for name in supplied:
        context.set_parameter_source(name, ParameterSource.COMMANDLINE)
    return context


def _scan_config(context: Context, base: Config, locale: str | None) -> Config:
    return _build_config(
        ctx=context,
        urls=["https://example.test"],
        scope_domains=[],
        cookies=[],
        headers=[],
        depth=3,
        rate_limit=1.0,
        headless=True,
        output_format="html",
        output_file=None,
        verbose=False,
        debug=False,
        quiet=True,
        base_config=base,
        locale=locale,
    )


def _analyze_config(context: Context, base: Config, locale: str | None) -> Config:
    return _build_local_config(
        ctx=context,
        recursive=True,
        include_json=False,
        output_format="html",
        output_file=None,
        verbose=False,
        debug=False,
        quiet=True,
        base_config=base,
        locale=locale,
    )


def test_scan_and_analyze_locale_precedence_is_cli_then_config_then_en() -> None:
    configured = Config.model_validate({"output": {"locale": "ko-KR"}})

    for builder in (_scan_config, _analyze_config):
        from_config = builder(_context(), configured, None)
        from_cli = builder(_context("locale"), configured, "en-US")
        from_default = builder(_context(), Config(), None)

        assert from_config.output.locale == "ko"
        assert from_cli.output.locale == "en"
        assert from_default.output.locale == "en"
        reporter = _build_reporter(from_config)
        assert isinstance(reporter, DashboardReporter)
        assert reporter.locale == "ko"


def test_non_html_reporters_do_not_receive_presentation_locale() -> None:
    config = Config.model_validate({"output": {"format": "json", "locale": "ko"}})

    reporter = _build_reporter(config)

    assert isinstance(reporter, JSONReporter)


def _model_locale(path: Path) -> str:
    html = path.read_text(encoding="utf-8")
    match = _MODEL_RE.search(html)
    assert match is not None
    return json.loads(match.group(1))["i18n"]["default_locale"]


def test_convert_locale_precedence_and_json_independence(tmp_path: Path) -> None:
    report = Report(config={"output": {"locale": "ko-KR"}})
    source = tmp_path / "report.json"
    source.write_text(report.model_dump_json(), encoding="utf-8")
    configured_html = tmp_path / "configured.html"
    override_html = tmp_path / "override.html"
    output_json = tmp_path / "output.json"
    runner = CliRunner()

    configured = runner.invoke(
        main,
        ["convert", str(source), "--format", "html", "--output", str(configured_html)],
    )
    override = runner.invoke(
        main,
        [
            "convert",
            str(source),
            "--format",
            "html",
            "--output",
            str(override_html),
            "--locale",
            "en-US",
        ],
    )
    json_result = runner.invoke(
        main,
        [
            "convert",
            str(source),
            "--format",
            "json",
            "--output",
            str(output_json),
            "--locale",
            "ko",
        ],
    )

    assert configured.exit_code == 0, configured.output
    assert override.exit_code == 0, override.output
    assert json_result.exit_code == 0, json_result.output
    assert _model_locale(configured_html) == "ko"
    assert _model_locale(override_html) == "en"
    json_payload = json.loads(output_json.read_text(encoding="utf-8"))
    assert "i18n" not in json_payload
    assert json_payload["config"]["output"]["locale"] == "ko-KR"


def test_cli_rejects_unsupported_locale_before_conversion(tmp_path: Path) -> None:
    source = tmp_path / "report.json"
    source.write_text(Report().model_dump_json(), encoding="utf-8")

    result = CliRunner().invoke(
        main,
        ["convert", str(source), "--locale", "fr-FR"],
    )

    assert result.exit_code == 2
    assert "must resolve to en, ko, or auto" in result.output
