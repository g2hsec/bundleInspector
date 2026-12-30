"""Probes in whole scans: findings stay the same, nothing is sent twice, targets share, and the console tells."""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from bundleInspector import cli
from bundleInspector.config import SERVER_PROBE_PRESETS
from bundleInspector.core.server_info.probes import groups as group_table
from bundleInspector.core.server_info.probes import plan
from bundleInspector.storage.models import Report
from tests.fixtures.probe_server import no_waiting
from tests.fixtures.server_info import SiteServer
from tests.test_core.test_server_info_scan import (
    _comparable,
    _config,
    _finding_rows,
    _products,
    _scan,
)

EXTENDED = SERVER_PROBE_PRESETS["extended"]


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)


@pytest.fixture(scope="module")
def site() -> Any:
    with SiteServer() as server:
        yield server


@pytest.fixture(scope="module")
def plain(site: SiteServer, tmp_path_factory: pytest.TempPathFactory) -> tuple[Report, Counter[Any]]:
    site.requests.clear()
    report = _scan(site.url, _config(tmp_path_factory.mktemp("plain")))
    return report, Counter(site.requests)


@pytest.fixture(scope="module")
def probed(site: SiteServer, tmp_path_factory: pytest.TempPathFactory) -> tuple[Report, Counter[Any]]:
    with pytest.MonkeyPatch.context() as patch:
        no_waiting(patch)
        site.requests.clear()
        report = _scan(site.url, _probing(tmp_path_factory.mktemp("probed")))
        return report, Counter(site.requests)


def _rows(report: Report) -> dict[str, tuple[int, str, str | None]]:
    assert report.server_info is not None
    (host,) = report.server_info.hosts
    return {row.group: (row.requests, row.outcome, row.reason_code) for row in host.probes}


def _probing(tmp_path: Path, groups: Any = EXTENDED, **options: Any) -> Any:
    return _config(tmp_path, probes=list(groups), **options)


def test_probes_add_only_what_they_count(
    plain: tuple[Report, Counter[Any]], probed: tuple[Report, Counter[Any]],
) -> None:
    (without, before), (report, after) = plain, probed
    info = report.server_info
    assert info is not None and info.probes == list(EXTENDED) and info.state == "collected"
    extra = after - before
    assert not before - after  # the scan itself is the same
    assert sum(extra.values()) == info.counts.probe_requests == sum(row[0] for row in _rows(report).values()) > 0
    assert not any(header.lower().startswith(("cookie:", "authorization:")) for _, _, headers in extra for header in headers)
    assert _finding_rows(report) == _finding_rows(without) and report.findings
    assert report.completeness.status == without.completeness.status
    assert _products(report)["front/nginx"] == ("confirmed", "1.24.0")
    assert {row[1] for row in _rows(report).values()} <= {"completed", "skipped"}


@pytest.mark.parametrize("broken", ["notfound", "methods"])
def test_a_broken_group_costs_no_finding(
    broken: str, site: SiteServer, plain: tuple[Report, Counter[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fail(probe: Any) -> bool:
        raise RuntimeError("broken")

    monkeypatch.setitem(group_table.GROUPS, broken, fail)
    report = _scan(site.url, _probing(tmp_path, ["notfound", "range", "methods"]))
    assert _finding_rows(report) == _finding_rows(plain[0])
    assert _rows(report)[broken] == (0, "failed", "internal_error")
    assert all(row[1] != "failed" for name, row in _rows(report).items() if name != broken)
    added = {issue.code for issue in report.completeness.issues} - {issue.code for issue in plain[0].completeness.issues}
    assert added == {"server_info_incomplete"} and report.completeness.status == plain[0].completeness.status


@pytest.mark.parametrize("at", [0, 3, 7])
def test_an_interrupted_probe_run_is_finished_and_not_repeated(
    at: int, site: SiteServer, probed: tuple[Report, Counter[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    whole, sent = probed
    started: list[str] = []
    run_group = plan.OriginProbe._run_group

    async def stopping(self: Any, name: str) -> Any:
        started.append(name)
        if len(started) > at:
            raise KeyboardInterrupt
        return await run_group(self, name)

    site.requests.clear()
    with monkeypatch.context() as patch:
        patch.setattr(plan.OriginProbe, "_run_group", stopping)
        with pytest.raises(KeyboardInterrupt):
            _scan(site.url, _probing(tmp_path))
    assert started == list(EXTENDED[:at + 1])
    resumed = _scan(site.url, _probing(tmp_path, resume=True))
    assert _comparable(resumed) == _comparable(whole)
    # Random paths differ, their number does not. Only the scan itself asks again for a missing source map.
    count = Counter("random" if len(target) == 17 else target for _, target, _ in site.requests)
    assert count["random"] == sum(number for (_, target, _), number in sent.items() if len(target) == 17)
    assert count["/favicon.ico"] == 1


def test_a_finished_scan_with_probes_is_reused(site: SiteServer, probed: tuple[Report, Counter[Any]]) -> None:
    first, _ = probed
    site.requests.clear()
    again = _scan(site.url, _probing(Path(first.config["cache_dir"]), resume=True))
    assert not site.requests and again.server_info == first.server_info


def test_no_probe_when_the_deadline_is_over(site: SiteServer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def never(self: Any) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(plan.ProbeRunner, "run", never)
    config = _probing(tmp_path)
    object.__setattr__(config.server_info, "probe_deadline_s", 0.2)
    report = _scan(site.url, config)
    assert report.server_info is not None and report.findings
    assert (report.server_info.state, report.server_info.reason_code) == ("partial", "probe_deadline")


# --- the command line -----------------------------------------------------------------------------


def _command(tmp_path: Path, *arguments: str) -> tuple[str, dict[str, Any]]:
    config, output = tmp_path / "config.json", tmp_path / "report.json"
    config.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"), "crawler": {"rate_limit": 0, "max_retries": 0, "request_timeout": 10},
    }), encoding="utf-8")
    result = CliRunner().invoke(cli.main, [
        "scan", *arguments, "--no-headless", "--config", str(config), "--job-id", "probes", "--format", "json",
        "--output", str(output)])
    assert result.exit_code == 0, result.output
    return " ".join(result.output.split()), json.loads(output.read_text("utf-8"))


def test_targets_of_one_origin_are_probed_once(site: SiteServer, tmp_path: Path) -> None:
    site.requests.clear()
    _, report = _command(
        tmp_path, site.url, f"{site.url}other", "--target-mode", "url", "--target-concurrency", "2",
        "--server-probes", "methods,rawhttp", "--quiet")
    info = report["server_info"]
    assert len(report["targets"]) == 2 and info["probes"] == ["methods", "rawhttp"]
    (host,) = info["hosts"]
    assert len(host["target_ids"]) == 2
    sent = [method for method, _, _ in site.requests if method in {"OPTIONS", "FOO"}]
    assert len(sent) == len(set(sent)) == next(row["requests"] for row in host["probes"] if row["group"] == "methods")
    assert info["counts"]["probe_requests"] == sum(row["requests"] for row in host["probes"])


def test_the_console_says_what_is_sent(site: SiteServer, tmp_path: Path) -> None:
    output, report = _command(tmp_path, site.url, "--server-probes", "methods,dns,waf", "--verbose")
    assert "DNS lookups for scanned hosts are sent to cloudflare-dns.com" in output
    assert "The waf probe sends harmless strings that filters may block" in output
    counted = report["server_info"]["counts"]["probe_requests"]
    rows = {row["group"]: row["requests"] for row in report["server_info"]["hosts"][0]["probes"]}
    assert f"Server probes: {counted} requests (methods {rows['methods']}, waf {rows['waf']}, dns 0)" in output


def test_a_scan_without_probes_prints_nothing_about_them(site: SiteServer, tmp_path: Path) -> None:
    output, report = _command(tmp_path, site.url, "--verbose")
    assert "Server probes" not in output and "DNS lookups" not in output and report["server_info"]["probes"] == []


@pytest.mark.parametrize("arguments, text", [
    (("--server-probes", "nmap"), "unknown probe group 'nmap'"), (("--server-probes", ","), "no probe group named"),
    (("--server-probes", "basic,icon"), "unknown probe group 'basic'"),
    (("--server-probe-budget", "65"), "65 is not in the range 1<=x<=64"),
    (("--no-server-info", "--server-probes", "icon"), "--server-probes needs --server-info"),
])
def test_a_wrong_choice_ends_before_a_request(arguments: tuple[str, ...], text: str, site: SiteServer) -> None:
    site.requests.clear()
    result = CliRunner().invoke(cli.main, ["scan", site.url, *arguments])
    assert result.exit_code == 2 and text in " ".join(result.output.replace("│", " ").split()) and not site.requests


def test_the_help_names_the_risks() -> None:
    text = " ".join(CliRunner().invoke(cli.main, ["scan", "--help"]).output.split())
    for sentence in (
        "Off by default. Use none, basic, extended, all, or a comma-separated list of icon, notfound, range, tls, "
        "methods, rawhttp, h2, tls_anomaly, confirm, graphql, waf, dns, origin.",
        "Use only on systems you are authorized to test.", "No cookies or credentials are attached.",
        "it can trigger alerts or a temporary block of your address",
        "sends the names of the scanned hosts to a public DNS-over- HTTPS resolver",
        "contacts an address only if that address is written in the scope",
    ):
        assert sentence.replace("- ", "-") in text.replace("- ", "-"), sentence
