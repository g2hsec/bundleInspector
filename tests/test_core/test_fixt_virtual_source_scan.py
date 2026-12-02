"""FIX-R4T2 item 1 (R4-04) in the scan: source items run before their scripts, a source whose own
window ends is disclosed once, and a resumed run never analyzes a finished source again while its
findings equal those of an uninterrupted run."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

import bundleInspector.core.orchestrator as orchestration
from bundleInspector.config import Config
from bundleInspector.core import asset_analysis
from bundleInspector.core.analysis_deadline import ANALYSIS_DEADLINE_REASON
from bundleInspector.core.virtual_source_work import VIRTUAL_SOURCE_STATE_KEY
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.models import JSAsset

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"


class _Killed(BaseException):
    """The process ended (a kill) in the middle of the analyze stage."""


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("virtual source fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _owner(tmp_path):
    return orchestration.Orchestrator(Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp", job_id="virtual-source-items",
        performance={"execution": "legacy"}, crawler={"use_headless": False},
    ))


def _scripts(owner):
    files = sorted(path for path in _CORPUS.rglob("*.js") if path.is_file())[:6]
    assets = []
    for index in range(2):
        chosen = files[index * 3:index * 3 + 3]
        script = f'fetch("/api/generated-{index}", {{method: "POST"}});\n'
        asset = JSAsset(
            id=f"script-{index}", url=f"https://example.test/{index}.js", content=script.encode(),
            content_hash=str(index + 1) * 64, is_first_party=True,
        )
        owner._sourcemaps[asset.content_hash] = SourceMapInfo(
            url=f"{asset.url}.map", content=None, is_inline=False,
            sources=[f"webpack:///src/{path.name}" for path in chosen],
            sources_content=[path.read_text(encoding="utf-8") for path in chosen], mappings="",
        )
        assets.append(asset)
    return assets


def _in_process_runner(calls, *, timeouts=(), kill_after=None):
    """`_run_bounded_process_batches` in this process, one item per batch."""
    async def run(task, payloads, *, on_batch=None, **_options):
        results = []
        for payload in payloads:
            if task is asset_analysis.analyze_virtual_source_task:
                if kill_after is not None and len(calls) >= kill_after:
                    raise _Killed()
                calls.append(payload[0].key)
                result = (
                    TimeoutError("asset work exceeded 1.000s") if payload[0].key in timeouts
                    else task(payload)
                )
            else:
                result = task(payload)
            results.append(result)
            if on_batch is not None:
                await on_batch([payload], [result])
        return results

    return run


def _rows(findings):
    return json.dumps(
        [finding.model_dump(mode="json", exclude={"id", "created_at"}) for finding in findings],
        sort_keys=True,
    )


async def test_each_source_is_its_own_item_and_a_late_one_is_disclosed(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    assets = _scripts(owner)
    calls: list = []
    monkeypatch.setattr(orchestration, "_parallel_workers", lambda: 1)
    monkeypatch.setattr(orchestration, "_run_bounded_process_batches", _in_process_runner(calls))
    rows = await owner._stage_analyze(assets)
    assert len(calls) == 6 and len(set(calls)) == 6
    assert any(finding.metadata.get("virtual_source") for finding in rows)

    late = owner._sourcemaps[assets[1].content_hash].sources[0]
    late_owner = _owner(tmp_path / "late")
    late_assets = _scripts(late_owner)
    late_calls: list = []
    late_key = next(key for key in calls if key[0] == late)
    monkeypatch.setattr(
        orchestration, "_run_bounded_process_batches",
        _in_process_runner(late_calls, timeouts={late_key}),
    )
    late_rows = await late_owner._stage_analyze(late_assets)
    issues = [
        issue for issue in late_owner._build_completeness().issues
        if issue.code == "virtual_source_analysis_incomplete"
        and issue.details.get("reason") == ANALYSIS_DEADLINE_REASON
    ]
    assert [issue.details.get("skipped_sources") for issue in issues] == [1]
    # Nothing of the late source is reported (not even as another finding's occurrence); every
    # other source still is.
    def origins(findings):
        return {
            occurrence.get("original_file_url")
            for finding in findings
            for occurrence in [
                {"original_file_url": finding.evidence.original_file_url},
                *finding.metadata.get("source_occurrences", ()),
            ]
            if finding.metadata.get("virtual_source") or occurrence.get("kind") == "virtual_source"
        } - {None}

    assert late in origins(rows)
    assert origins(late_rows) == origins(rows) - {late}


async def test_a_killed_run_resumes_without_analyzing_a_finished_source_again(tmp_path, monkeypatch):
    monkeypatch.setattr(orchestration, "_parallel_workers", lambda: 1)
    reference_owner = _owner(tmp_path / "reference")
    reference_calls: list = []
    monkeypatch.setattr(orchestration, "_run_bounded_process_batches", _in_process_runner(reference_calls))
    reference = _rows(await reference_owner._stage_analyze(_scripts(reference_owner)))

    owner = _owner(tmp_path / "killed")
    assets = _scripts(owner)
    killed_calls: list = []
    monkeypatch.setattr(
        orchestration, "_run_bounded_process_batches", _in_process_runner(killed_calls, kill_after=4),
    )
    with pytest.raises(_Killed):
        await owner._stage_analyze(assets)
    assert len(killed_calls) == 4
    stored = await owner._finding_store.get_checkpoint(referenced_findings=True)
    durable = [
        (entry["path"], entry["sha256"])
        for entries in stored.stage_state[VIRTUAL_SOURCE_STATE_KEY].values() for entry in entries
    ]
    assert durable and set(durable) <= set(killed_calls)

    resumed = _owner(tmp_path / "killed")
    resumed.config.resume = True
    resumed_assets = _scripts(resumed)
    assert await resumed._load_checkpoint([]) is not None
    resumed_calls: list = []
    monkeypatch.setattr(orchestration, "_run_bounded_process_batches", _in_process_runner(resumed_calls))
    rows = await resumed._stage_analyze(resumed_assets)
    assert not set(resumed_calls) & set(durable)
    assert len(resumed_calls) == 6 - len(durable)
    assert _rows(rows) == reference
    final = await resumed._finding_store.get_checkpoint(referenced_findings=True)
    assert final.stage_state[VIRTUAL_SOURCE_STATE_KEY] == {}
