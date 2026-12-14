"""F02-5 (local `analyze` path): module-export references linked across local chunk files."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.correlator.module_export_linker import COMPONENT, MODULE_EXPORT_STATE_KEY
from bundleInspector.rules.module_exports import RESOLUTION_METADATA_KEY
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Finding, Report

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"
_RESOLVED = "https://api.example.com/v1/lan001A05"


def _copy_split(root: Path) -> Path:
    target = root / "split"
    shutil.copytree(FIXTURES / "user_snippet_a_split", target)
    return target


def _config(tmp_path: Path, job_id: str, *, isolated: bool = False, resume: bool = False) -> Config:
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id=job_id,
        performance={
            "execution": "isolated" if isolated else "legacy",
            "workers": 1,
            "worker_start_timeout_s": 60.0,
        },
    )
    config.resume = resume
    config.ensure_dirs()
    return config


async def _run(paths: list[Path], config: Config) -> Report:
    report = await cli._run_local_analysis(
        [str(path) for path in paths],
        recursive=True,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )
    assert isinstance(report, Report)
    return report


def _endpoints(report: Report) -> list[Finding]:
    return [finding for finding in report.findings if finding.value_type == "api_endpoint"]


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(mode="json", exclude={"id", "created_at", "correlation_ids", "cluster_id"})


def _linker_issues(report: Report) -> list[tuple[str, Any]]:
    return [
        (issue.code, issue.details.get("reason"))
        for issue in report.completeness.issues
        if issue.details.get("component") == COMPONENT
    ]


@pytest.mark.asyncio
async def test_local_analyze_of_both_chunks_resolves_the_request(tmp_path: Path) -> None:
    source = _copy_split(tmp_path)
    provider, consumer = source / "179.chunk.js", source / "412.chunk.js"

    directory = await _run([source], _config(tmp_path, "directory"))
    forward = await _run([provider, consumer], _config(tmp_path, "forward"))
    backward = await _run([consumer, provider], _config(tmp_path, "backward"))

    (endpoint,) = _endpoints(directory)
    assert endpoint.extracted_value == _RESOLVED
    assert endpoint.evidence.file_url == consumer.as_uri()
    assert endpoint.metadata["request_contract"]["headers"]["Group-Seq"] == "group-7"
    references = endpoint.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert {item["location"]["asset_url"] for item in references} == {provider.as_uri()}
    for report in (forward, backward):
        assert [_stable(item) for item in _endpoints(report)] == [_stable(endpoint)]
    for report in (directory, forward, backward):
        assert _linker_issues(report) == []


@pytest.mark.asyncio
async def test_one_chunk_alone_keeps_its_placeholder(tmp_path: Path) -> None:
    source = _copy_split(tmp_path)

    report = await _run([source / "412.chunk.js"], _config(tmp_path, "alone"))

    assert [finding.extracted_value for finding in _endpoints(report)] == ["${...}/lan001A05"]
    assert _linker_issues(report) == []


@pytest.mark.asyncio
async def test_local_resume_restores_the_summaries_and_links_once(tmp_path: Path) -> None:
    source = _copy_split(tmp_path)

    fresh = await _run([source], _config(tmp_path, "resume"))
    checkpoint = await FindingStore(tmp_path / "cache" / "resume").get_checkpoint()
    resumed = await _run([source], _config(tmp_path, "resume", resume=True))
    again = await _run([source], _config(tmp_path, "resume", resume=True))

    assert checkpoint is not None
    assert sorted(
        Path(summary["file_url"]).name for summary in checkpoint.stage_state[MODULE_EXPORT_STATE_KEY]
    ) == ["179.chunk.js", "412.chunk.js"]
    (endpoint,) = _endpoints(fresh)
    assert endpoint.extracted_value == _RESOLVED
    for report in (resumed, again):
        assert [_stable(item) for item in _endpoints(report)] == [_stable(endpoint)]
        assert len(report.findings) == len(fresh.findings)


@pytest.mark.asyncio
async def test_isolated_executor_hands_on_the_summaries(tmp_path: Path) -> None:
    source = _copy_split(tmp_path)

    legacy = await _run([source], _config(tmp_path, "legacy"))
    isolated = await _run([source], _config(tmp_path, "isolated", isolated=True))

    (endpoint,) = _endpoints(legacy)
    assert endpoint.extracted_value == _RESOLVED
    assert [_stable(item) for item in _endpoints(isolated)] == [_stable(endpoint)]
