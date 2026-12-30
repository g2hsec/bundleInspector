"""A script that does not fit a worker is read as text; the rest of the run is as usual (F10-f)."""

from __future__ import annotations

import hashlib

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import execution_policy
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.storage.models import JSAsset

_MIB = 1024 * 1024
_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz1A2"
# 28,000 punctuators: 120 MiB at 4,500 bytes each, on top of the 64 MiB of a process.
_LARGE = f'const token = "{_TOKEN}"; fetch("/api/v1/large");\n' + "x.y(z);\n" * 7_000
_SMALL = 'fetch("/api/v1/small");\n'


@pytest.fixture(autouse=True)
def limit(monkeypatch):
    def no_network(*_args, **_kwargs):
        raise AssertionError("fixture network is forbidden")

    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    monkeypatch.setattr(execution_policy, "automatic_worker_memory_limit", lambda: 170 * _MIB)


def _config(tmp_path, **performance):
    return Config(
        cache_dir=tmp_path / "cache", job_id="text",
        parser={"beautify": False, "resolve_sourcemaps": False},
        performance={"execution": "isolated", "workers": 2, **performance},
    )


def _requests(findings):
    return {finding.extracted_value for finding in findings if finding.value_type == "api_endpoint"}


def _issues(completeness):
    return [
        (issue.stage, issue.details["reason"], issue.affected_count, issue.retryable)
        for issue in completeness.issues if issue.code == "asset_analyzed_as_text"
    ]


async def _local(tmp_path, config):
    for name, source in (("large.js", _LARGE), ("small.js", _SMALL)):
        (tmp_path / name).write_text(source, encoding="utf-8", newline="\n")
    return await cli._run_local_analysis(
        [str(tmp_path / "large.js"), str(tmp_path / "small.js")],
        recursive=False, include_json=False, verbose=False, quiet=True, config=config,
    )


@pytest.mark.asyncio
async def test_a_local_analysis_keeps_every_other_file(tmp_path):
    report = await _local(tmp_path, _config(tmp_path))
    assert _requests(report.findings) == {"/api/v1/small"}
    assert _TOKEN in {finding.extracted_value for finding in report.findings}
    assert not report.completeness.is_complete
    assert _issues(report.completeness) == [("analyze", "input_size", 1, False)]
    large, small = sorted(report.assets, key=lambda asset: -asset.size)
    assert large.parser_used == "regex" != small.parser_used
    assert large.parse_errors[0] == "Analyzed as text only (input_size) - structural AST unavailable"


@pytest.mark.asyncio
async def test_a_remote_scan_parses_and_analyzes_the_text(tmp_path):
    owner = Orchestrator(_config(tmp_path))
    assets = []
    for name, source in (("large", _LARGE), ("small", _SMALL)):
        content = source.encode()
        asset = JSAsset(
            url=f"https://example.test/{name}.js", content=content, size=len(content),
            content_hash=hashlib.sha256(content).hexdigest(),
        )
        await owner._artifact_store.store_js(content, asset.url)
        assets.append(asset)
    await owner._stage_parse(assets)
    assert [asset.parser_used == "regex" for asset in assets] == [True, False]
    findings = await owner._stage_analyze(assets)
    assert _requests(findings) == {"/api/v1/small"}
    assert _TOKEN in {finding.extracted_value for finding in findings}
    assert _issues(owner._build_completeness()) == [("analyze", "input_size", 1, False)]


@pytest.mark.asyncio
async def test_without_a_limit_the_same_file_is_analyzed_in_full(tmp_path):
    report = await _local(tmp_path, _config(tmp_path, worker_memory_limit_mib=None))
    assert _requests(report.findings) == {"/api/v1/large", "/api/v1/small"}
    assert _issues(report.completeness) == []
