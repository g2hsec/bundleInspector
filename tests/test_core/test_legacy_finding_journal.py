"""Legacy remote producers use native referenced checkpoint finding storage."""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timedelta, timezone, tzinfo

import httpx
import pytest
from pydantic_core import SchemaValidator

import bundleInspector.core.orchestrator as orchestration
import bundleInspector.storage.finding_store as storage
from bundleInspector.config import Config
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.terminal_analysis import (
    capture_terminal_analysis,
    capture_terminal_analysis_journal,
)
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import JSAsset, PipelineCheckpoint, Report
from bundleInspector.storage.report_record_spool import SpoolUnsupported
from tests.test_core.test_local_asset_execution import _finding


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("legacy journal fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _owner(tmp_path):
    return orchestration.Orchestrator(Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp",
        job_id="legacy-journal", performance={"execution": "legacy"},
        crawler={"use_headless": False},
    ))


async def test_legacy_worker_results_keep_enriched_order_beyond_checkpoint_cap(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    assets = [JSAsset(
        id=f"asset-{index}", url=f"https://example.test/{index}.js",
        content_hash=str(index + 1) * 64,
    ) for index in range(3)]
    original = []

    async def worker_results(_task, payloads, **_kwargs):
        results = []
        for index, asset, *_rest in payloads:
            finding = _finding(f"worker-{index}")
            finding.evidence.file_url = asset.url
            finding.evidence.file_hash = asset.content_hash
            finding.metadata["enriched_context"] = "x" * (40 * 1024)
            original.append(finding)
            results.append((index, True, [], None, "fixture", [finding], [], {}, ()))
        return results

    monkeypatch.setattr(orchestration, "_parallel_workers", lambda: 1)
    monkeypatch.setattr(orchestration, "_run_bounded_process_batches", worker_results)
    cap = 64 * 1024
    monkeypatch.setattr(storage, "_MAX_CHECKPOINT_BYTES", cap)
    rows = await owner._stage_analyze(assets)
    assert type(rows) is JournalFindings
    assert [f.model_dump(mode="json") for f in rows] == [f.model_dump(mode="json") for f in original]
    assert sum(len(f.model_dump_json()) for f in original) > cap
    compact = await owner._finding_store.get_checkpoint(referenced_findings=True)
    assert compact.schema_version == 3 and compact.findings == []
    assert compact.finding_blocks == list(rows.blocks)
    assert owner._finding_store._checkpoint_path.stat().st_size < cap
    assert owner._analyze_stage_state["analyze_complete_hashes"] == [a.content_hash for a in assets]


@pytest.mark.parametrize("terminal", [False, True])
async def test_completed_inline_json_checkpoint_promotes_and_reuses_native_pages(
    tmp_path, terminal,
):
    owner = _owner(tmp_path)
    finding = _finding("old-checkpoint")
    finding.created_at = datetime(
        2026, 11, 3, 4, 5, 6, 654321, tzinfo=timezone(timedelta(hours=-3, minutes=-30)),
    )
    terminal_snapshot = None
    if terminal:
        report = Report(
            job_id=owner.job_id, findings=[finding], completed_at=datetime.now(timezone.utc),
        )
        finalize_report(report)
        terminal_snapshot = capture_terminal_analysis(report)
    await owner._store_checkpoint(
        PipelineStage.ANALYZE, [], findings=[finding], terminal_analysis_snapshot=terminal_snapshot,
    )
    decoded = await owner._finding_store.get_checkpoint()
    native_stamp = SchemaValidator({"type": "datetime"}).validate_json('"2000-01-01T00:00:00+01:00"')
    assert type(decoded.findings[0].created_at.tzinfo) is type(native_stamp.tzinfo)
    expected = decoded.findings[0].model_dump(mode="json")
    owner.config.resume = True
    loaded = await owner._load_checkpoint([])
    assert loaded is not None
    rows = await owner._checkpoint_findings(loaded)
    assert type(rows) is JournalFindings
    assert [f.model_dump(mode="json") for f in rows] == [expected]
    stamp = rows[0].created_at
    assert type(stamp.tzinfo) is timezone
    assert stamp.isoformat() == decoded.findings[0].created_at.isoformat()
    assert stamp.timestamp() == decoded.findings[0].created_at.timestamp()

    await owner._store_checkpoint(PipelineStage.ANALYZE, [], findings=rows)
    stored = await owner._finding_store.get_checkpoint(referenced_findings=True)
    before = sorted(path.name for path in (owner._finding_store.base_path / "analysis-findings").glob("*.block"))
    reused = await owner._checkpoint_findings(stored)
    assert reused.blocks == rows.blocks
    assert sorted(path.name for path in (owner._finding_store.base_path / "analysis-findings").glob("*.block")) == before

    header = Report(job_id=owner.job_id, completed_at=datetime.now(timezone.utc))
    finalize_report(header)
    terminal_references = capture_terminal_analysis_journal(header, reused)
    await owner._store_checkpoint(
        PipelineStage.ANALYZE, [], findings=reused,
        terminal_analysis_snapshot=terminal_references,
    )
    compact_terminal = await owner._load_checkpoint([])
    assert compact_terminal.schema_version == 4
    before = sorted(path.name for path in (owner._finding_store.base_path / "analysis-findings").glob("*.block"))
    terminal_rows = await owner._checkpoint_findings(compact_terminal)
    assert terminal_rows.blocks == terminal_references.finding_blocks
    assert sorted(path.name for path in (owner._finding_store.base_path / "analysis-findings").glob("*.block")) == before


async def test_checkpoint_timestamp_translation_preserves_fold_and_rejects_custom_timezone(tmp_path):
    decoded = PipelineCheckpoint.model_validate_json(PipelineCheckpoint(
        job_id="fixture", findings=[_finding("time")],
    ).model_dump_json()).findings[0]
    decoded.created_at = decoded.created_at.replace(fold=1)
    normalized = list(orchestration._checkpoint_journal_records([decoded]))[0]
    assert normalized.created_at == decoded.created_at
    assert normalized.created_at.isoformat() == decoded.created_at.isoformat()
    assert normalized.created_at.fold == 1
    assert normalized.created_at.microsecond == decoded.created_at.microsecond
    assert type(normalized.created_at.tzinfo) is timezone

    class CustomTimezone(tzinfo):
        def utcoffset(self, _stamp):
            raise AssertionError("custom timezone hooks must not be admitted")

    custom = _finding("custom")
    custom.created_at = datetime(2026, 11, 3, tzinfo=CustomTimezone())
    assert list(orchestration._checkpoint_journal_records([custom]))[0] is custom
    store = storage.FindingStore(tmp_path / "journal")
    rows = JournalFindings(await store.create_analysis_finding_journal("fixture"))
    with pytest.raises(SpoolUnsupported, match="timezone is unsupported"):
        rows.extend(orchestration._checkpoint_journal_records([custom]))


def test_checkpoint_timestamp_migration_does_not_require_timezone_class_export():
    result = subprocess.run(
        [sys.executable, "-c", """
import pydantic_core
pydantic_core.__dict__.pop("TzInfo", None)
from datetime import datetime, timedelta, timezone
from bundleInspector.core.orchestrator import _checkpoint_journal_records
from bundleInspector.storage.models import PipelineCheckpoint
from tests.test_core.test_local_asset_execution import _finding
finding = _finding("old-core")
finding.created_at = datetime(2026, 11, 3, 4, 5, 6, 654321,
                             tzinfo=timezone(timedelta(hours=5, minutes=45)))
decoded = PipelineCheckpoint.model_validate_json(PipelineCheckpoint(
    job_id="old-core", findings=[finding],
).model_dump_json()).findings[0]
decoded.created_at = decoded.created_at.replace(fold=1)
restored = list(_checkpoint_journal_records([decoded]))[0]
assert type(restored.created_at.tzinfo) is timezone
assert restored.created_at.isoformat() == decoded.created_at.isoformat()
assert restored.created_at.timestamp() == decoded.created_at.timestamp()
assert restored.created_at.microsecond == 654321
assert restored.created_at.fold == 1
"""],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
