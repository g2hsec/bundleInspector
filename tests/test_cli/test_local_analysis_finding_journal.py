"""Local analysis keeps raw findings referenced through correlation and classification."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager

import pytest

import bundleInspector.cli as cli
import bundleInspector.core.local_asset_execution as execution
from bundleInspector.reporter import journal_input
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import PipelineCheckpoint
from tests.test_cli.test_local_isolated_execution import _config, _run
from tests.test_core.test_local_asset_execution import _asset, _finding


async def test_referenced_groups_reorder_and_drop_invalidated_assets_without_reading(
    tmp_path, monkeypatch,
):
    store = FindingStore(tmp_path / "job")
    journal = await store.create_analysis_finding_journal("job")
    first, second = JournalFindings(journal), JournalFindings(journal)
    first.extend([_finding("a")])
    second.extend([_finding("b")])
    all_findings = JournalFindings(journal, (*first.blocks, *second.blocks))
    checkpoint = PipelineCheckpoint(
        schema_version=3, job_id="job", stage="normalize",
        finding_blocks=list(all_findings.blocks),
        stage_state={
            execution._GROUPS_KEY: {"a": 1, "b": 1},
            execution._ORDER_KEY: ["a", "b"],
            # Asset a must replay normalization, so its previous findings are invalid.
            "analyze_complete_assets": ["b"],
        },
    )

    def forbidden(_self):
        pytest.fail("restoring group ownership must not hydrate raw findings")

    monkeypatch.setattr(JournalFindings, "__iter__", forbidden)
    groups, completed = execution._restore_groups(
        [_asset("b"), _asset("a")], checkpoint, all_findings, journal,
    )

    assert completed == {"b"}
    assert set(groups) == {"b"}
    assert groups["b"].blocks == second.blocks


async def test_repacked_page_restores_authenticated_asset_ordinals(tmp_path, monkeypatch):
    store = FindingStore(tmp_path / "job")
    journal = await store.create_analysis_finding_journal("job")
    rows = JournalFindings(journal)
    rows.extend([_finding("a"), _finding("b"), _finding("c")])
    assert len(rows.blocks) == 1  # Finalization may repack multiple asset groups.
    checkpoint = PipelineCheckpoint(
        schema_version=3, job_id="job", stage="normalize",
        finding_blocks=list(rows.blocks),
        stage_state={execution._GROUPS_KEY: {"a": 1, "b": 1, "c": 1},
                     execution._ORDER_KEY: ["a", "b", "c"],
                     "analyze_complete_assets": ["b", "c"]},
    )
    original = journal.iter_findings

    def forbidden(*_args):
        pytest.fail("range reconstruction must not hydrate records")

    monkeypatch.setattr(journal, "iter_findings", forbidden)
    groups, completed = execution._restore_groups(
        [_asset("c"), _asset("b"), _asset("a")], checkpoint, rows, journal,
    )
    assert completed == {"b", "c"} and set(groups) == {"b", "c"}
    monkeypatch.setattr(journal, "iter_findings", original)
    assert [row.extracted_value for row in groups["b"]] == [_finding("b").extracted_value]
    assert [row.extracted_value for row in groups["c"]] == [_finding("c").extracted_value]
    assert groups["b"][-1].extracted_value == _finding("b").extracted_value


async def test_local_checkpoint_resume_keeps_references_until_report(tmp_path, monkeypatch):
    paths = [tmp_path / f"journal-{index}.js" for index in range(3)]
    for index, path in enumerate(paths):
        path.write_text(f'fetch("/journal-{index}");', encoding="utf-8")
    config = _config(tmp_path, "journal-local")
    original_extend = JournalFindings.extend
    original_iter = JournalFindings.__iter__
    original_observe = cli.observe_local_checkpoint
    appended = []
    iterations = []

    def extend(self, findings):
        original_extend(self, findings)
        appended.append(self.blocks)

    def iterate(self):
        iterations.append(len(self))
        return original_iter(self)

    @contextmanager
    def interrupt_after_committed_group(generation):
        with original_observe(generation):
            yield
        if appended:
            raise asyncio.CancelledError("after durable finding descriptor checkpoint")

    monkeypatch.setattr(JournalFindings, "extend", extend)
    monkeypatch.setattr(JournalFindings, "__iter__", iterate)
    monkeypatch.setattr(cli, "observe_local_checkpoint", interrupt_after_committed_group)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    assert iterations == []

    store = FindingStore(config.cache_dir / config.job_id)
    checkpoint = await store.get_checkpoint(referenced_findings=True)
    assert checkpoint.schema_version == 3
    assert checkpoint.findings == [] and checkpoint.finding_blocks
    completed = checkpoint.stage_state["analyze_complete_assets"]
    assert len(completed) == 1
    restored = await store.get_checkpoint_findings(checkpoint)
    assert type(restored) is JournalFindings and len(restored) > 0
    assert iterations == []

    monkeypatch.setattr(cli, "observe_local_checkpoint", original_observe)
    original_runner = execution.run_configured_asset_slots
    resumed_assets = []

    async def recording_runner(task, payloads, **kwargs):
        def recorded():
            for payload in payloads:
                resumed_assets.append(payload[1].id)
                yield payload

        return await original_runner(task, recorded(), **kwargs)

    monkeypatch.setattr(execution, "run_configured_asset_slots", recording_runner)
    config.resume = True
    captures = []
    capture = journal_input.capture_journal_report

    def capture_report(header, rows, spool):
        assert header.findings == [] and type(rows) is JournalFindings
        captures.append(len(rows))
        return capture(header, rows, spool)

    monkeypatch.setattr(journal_input, "capture_journal_report", capture_report)
    report = await _run(paths, config)
    assert captures == [len(report.findings)]

    assert len(resumed_assets) == 2
    assert not set(completed).intersection(resumed_assets)
    assert {f"/journal-{index}" for index in range(3)} <= {
        finding.extracted_value for finding in report.findings
    }
    final_checkpoint = await store.get_checkpoint(referenced_findings=True)
    assert final_checkpoint.schema_version == 4
    assert final_checkpoint.findings == [] and final_checkpoint.finding_blocks
    assert final_checkpoint.terminal_analysis_snapshot is not None
    assert "findings" not in final_checkpoint.terminal_analysis_snapshot.model_dump()
    assert list(final_checkpoint.terminal_analysis_snapshot.finding_blocks) == final_checkpoint.finding_blocks
