"""FIX-R4T R4-01(c): a local `analyze` checkpoint that cannot be stored never ends the analysis.

The local path has its own checkpoint writer (`cli._run_local_analysis`). A checkpoint over the
64 MiB envelope limit (every local checkpoint re-serializes the line mappers and asset metadata
of every asset) used to end the command without a report, exactly like R4-01 in the scan path.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

import bundleInspector.cli as cli
import bundleInspector.storage.finding_store as storage
from bundleInspector.config import Config
from bundleInspector.core.completeness_semantics import ANALYSIS_NOTE, coverage_class
from bundleInspector.storage.atomic import AtomicCommitError
from bundleInspector.storage.models import PipelineCheckpoint


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args: Any, **_kwargs: Any) -> None:
        pytest.fail("local checkpoint fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _case(tmp_path, execution: str, count: int = 3):
    tmp_path.mkdir(parents=True, exist_ok=True)
    paths = [tmp_path / f"asset-{index}.js" for index in range(count)]
    for index, path in enumerate(paths):
        path.write_text(f'fetch("/local-checkpoint-{index}");', encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp",
        job_id=f"local-checkpoint-{execution}", performance={"execution": execution},
    )
    config.parser.resolve_sourcemaps = False
    return paths, config


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
async def test_local_checkpoints_over_the_limit_degrade_to_a_disclosed_note(tmp_path, monkeypatch, execution) -> None:
    paths, config = _case(tmp_path, execution)
    baseline_paths, baseline_config = _case(tmp_path / "baseline", execution)
    expected = await _run(baseline_paths, baseline_config)
    monkeypatch.setattr(storage, "_MAX_CHECKPOINT_BYTES", 64)

    report = await _run(paths, config)

    assert sorted(f.extracted_value for f in report.findings) == sorted(
        f.extracted_value for f in expected.findings
    )
    losses = [issue for issue in report.completeness.issues if issue.code == "checkpoint_persistence_failed"]
    assert losses and all(issue.details["reason"] == "size_limit" for issue in losses)
    assert all(issue.details["max_bytes"] == 64 and not issue.retryable for issue in losses)
    assert all(coverage_class(issue) == ANALYSIS_NOTE for issue in losses)
    store = storage.FindingStore(config.cache_dir / config.job_id)
    assert not store._checkpoint_path.exists()


async def test_local_checkpoint_integrity_failures_still_end_the_analysis(tmp_path, monkeypatch) -> None:
    paths, config = _case(tmp_path, "legacy")

    async def _fail(self: storage.FindingStore, checkpoint: PipelineCheckpoint) -> Any:
        raise AtomicCommitError(self._checkpoint_path, operation="replace", cause=OSError("synthetic"))

    monkeypatch.setattr(storage.FindingStore, "store_checkpoint", _fail)
    with pytest.raises(AtomicCommitError):
        await _run(paths, config)
