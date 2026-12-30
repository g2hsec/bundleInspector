"""Server information on the command line: options, console text, SARIF and conversion."""

from __future__ import annotations

import io
import json
from itertools import pairwise
from pathlib import Path
from typing import Any

import click
import pytest
from click.testing import CliRunner
from rich.console import Console

from bundleInspector import cli as cli_module
from bundleInspector.config import (
    SERVER_PROBE_GROUPS,
    SERVER_PROBE_PRESETS,
    Config,
    ServerInfoConfig,
)
from bundleInspector.core.server_info.summary import server_line, version_text
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import Report, ServerInfoReport, ServerVersion
from tests.fixtures.server_info import SITE, SiteServer, filled_report, page, report_of


def _printed(report: Report, monkeypatch: pytest.MonkeyPatch, **options: Any) -> str:
    buffer = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=buffer, width=220, color_system=None))
    cli_module._print_summary(report, **options)
    return buffer.getvalue()


# --- options ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("value", "expected"), [
    ("none", []), ("basic", list(SERVER_PROBE_PRESETS["basic"])), ("extended", list(SERVER_PROBE_PRESETS["extended"])),
    ("all", list(SERVER_PROBE_GROUPS)), ("DNS, icon", ["icon", "dns"]), ("icon,icon,", ["icon"]),
])
def test_probe_groups(value: str, expected: list[str]) -> None:
    config = Config()
    cli_module._apply_server_info_options(config, None, value, 5)
    assert config.server_info.probes == expected and config.server_info.max_requests_per_origin == 5


def test_presets_grow_and_name_real_groups() -> None:
    assert list(SERVER_PROBE_PRESETS) == ["none", "basic", "extended", "all"]
    sizes = [set(groups) for groups in SERVER_PROBE_PRESETS.values()]
    assert all(small < large for small, large in pairwise(sizes))
    assert not {"dns", "waf"} & set(SERVER_PROBE_PRESETS["extended"])


@pytest.mark.parametrize("enabled", [None, True, False])
def test_the_command_line_decides_over_the_file(enabled: bool | None) -> None:
    config = Config(server_info=ServerInfoConfig(enabled=enabled is not True, probes=["icon"]))
    before = config.server_info.enabled
    cli_module._apply_server_info_options(config, enabled, None, None)
    assert config.server_info.enabled is (before if enabled is None else enabled)
    assert config.server_info.probes == ["icon"]
    cli_module._apply_server_info_options(config, None, "none", None)
    assert config.server_info.probes == []


def test_probes_without_server_information_are_refused() -> None:
    with pytest.raises(click.BadParameter):
        cli_module._apply_server_info_options(Config(), False, "basic", None)


@pytest.mark.parametrize("arguments", [
    ["--server-probes", "foo"], ["--server-probes", ""], ["--server-probes", "basic,foo"], ["--server-probe-budget", "0"],
    ["--server-probe-budget", "65"], ["--no-server-info", "--server-probes", "basic"],
])
def test_wrong_options_stop_before_the_scan(arguments: list[str]) -> None:
    with SiteServer() as site:
        result = CliRunner().invoke(cli_module.main, ["scan", site.url, "--no-headless", *arguments])
        assert result.exit_code == 2, result.output
        assert not site.requests


# --- console ---------------------------------------------------------------------------------------


def test_the_summary_line() -> None:
    report = report_of([page(200, "", Server="nginx/1.24.0", X_Powered_By="PHP/8.2.1"), page(200, "", CF_RAY="8f1c2ab34d5e6f70-ICN")])
    line = server_line(report, [f"{SITE}/start"])
    assert line == "Cloudflare (CDN, medium) -> nginx 1.24.0 (web server, medium) -> PHP 8.2.1 (language, medium)"
    assert server_line(ServerInfoReport()) == "not identified (0 responses seen)"
    partial = report.model_copy(update={"state": "partial"})
    assert server_line(partial).endswith("(collected only in part)")
    other = report_of([page(200, "", Server="nginx/1.24.0")] * 2, urls=[f"{SITE}/", "https://b.example.com/"])
    assert server_line(other, ["https://b.example.com/"]) == "nginx 1.24.0 (web server, medium)   [+1 host]"


@pytest.mark.parametrize(("version", "text"), [
    (None, ""), ({"text": "1.2", "minimum": "1.2", "maximum_exclusive": "1.3"}, "1.2"), ({"minimum": "4.0"}, "4.0+"),
    ({"maximum_exclusive": "5.2"}, "before 5.2"), ({"minimum": "4.0", "maximum_exclusive": "5.2"}, "4.0 to before 5.2"),
])
def test_versions(version: dict[str, str] | None, text: str) -> None:
    assert version_text(None if version is None else ServerVersion(basis="behaviour", **{"text": "", **version})) == text


def test_the_console_shows_the_server_and_hides_markup(monkeypatch: pytest.MonkeyPatch) -> None:
    report = filled_report()
    assert report.server_info is not None
    host = report.server_info.hosts[0]
    host.products[0].name = "[red]nginx[/red]"
    host.evidence[0].value = "[link=http://x]y[/link]"
    short = _printed(report, monkeypatch)
    assert "[red]nginx[/red]" in short and "Server evidence" not in short
    long = _printed(report, monkeypatch, verbose=True)
    assert "Server evidence" in long and "[link=http://x]y[/link]" in long
    report.server_info = None
    assert "Server" not in _printed(report, monkeypatch, verbose=True)


# --- whole commands --------------------------------------------------------------------------------


def test_scan_reports_and_sarif(tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    with SiteServer() as site:
        config = tmp_path / "config.json"
        config.write_text(json.dumps({"cache_dir": str(tmp_path / "cache")}), encoding="utf-8")
        common = ["--no-headless", "--no-banner", "--config", str(config), "--format", "json", "--output", str(output)]
        result = CliRunner().invoke(cli_module.main, ["scan", site.url, *common])
        assert result.exit_code == 0, result.output
        report = json.loads(output.read_text("utf-8"))
        names = {product["product_id"] for host in report["server_info"]["hosts"] for product in host["products"]}
        assert {"nginx", "php", "wordpress"} <= names
        assert "server_probes" not in result.output

        off = CliRunner().invoke(cli_module.main, ["scan", site.url, "--no-server-info", *common])
        assert off.exit_code == 0, off.output
        assert "server_info" not in json.loads(output.read_text("utf-8"))


def test_sarif_has_a_property_and_no_result() -> None:
    report = filled_report()
    run = json.loads(SARIFReporter().generate(report))["runs"][0]
    assert run["results"] == []
    information = run["properties"]["bundleInspector"]["serverInfo"]
    assert information == {"state": "partial", "hosts": [{"origin": "https://a.example:443", "products": [
        {"id": "nginx", "name": "nginx", "layer": "front", "level": "medium", "version": "1.25.3"}]}]}
    without = json.loads(SARIFReporter().generate(filled_report(server_info=None)))["runs"][0]
    assert "bundleInspector" not in without.get("properties", {})


def test_conversion_keeps_the_section(tmp_path: Path) -> None:
    source, target = tmp_path / "report.json", tmp_path / "copy.json"
    source.write_text(filled_report().model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(cli_module.main, ["convert", str(source), "--format", "json", "--output", str(target)])
    assert result.exit_code == 0, result.output
    converted = ServerInfoReport.model_validate(json.loads(target.read_text("utf-8"))["server_info"])
    assert converted == filled_report().server_info


def test_local_analysis_ignores_the_section(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text("/*! jQuery v3.7.1 */window.__NUXT__={};fetch('/api/x')", encoding="utf-8")
    config, output = tmp_path / "config.json", tmp_path / "report.json"
    config.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"), "server_info": {"probes": ["icon"]}}), encoding="utf-8")
    result = CliRunner().invoke(cli_module.main, [
        "analyze", str(tmp_path / "app.js"), "--config", str(config), "--format", "json", "--output", str(output)])
    assert result.exit_code == 0, result.output
    assert "server_info" not in json.loads(output.read_text("utf-8"))
