"""Native legacy execution keeps checkpoint finding bodies out of the envelope."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import httpx
import pytest

import bundleInspector.cli as cli
import bundleInspector.storage.finding_store as storage
from bundleInspector.config import Config
from bundleInspector.storage.models import PipelineCheckpoint


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("legacy journal fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _case(tmp_path, count=3):
    paths = [tmp_path / f"asset-{index}.js" for index in range(count)]
    for index, path in enumerate(paths):
        path.write_text(f'fetch("/legacy-journal-{index}");', encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp",
        job_id="legacy-journal", performance={"execution": "legacy"},
    )
    config.parser.resolve_sourcemaps = False
    return paths, config


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )


def _sealed_checkpoint(config):
    store = storage.FindingStore(config.cache_dir / config.job_id)
    sealed = store._checkpoint_path.read_bytes()
    return PipelineCheckpoint.model_validate_json(store._open_checkpoint(sealed))


def _projection(findings):
    return [finding.model_dump(mode="json", exclude_computed_fields=True) for finding in findings]


def _enriched_analyzer(monkeypatch, *, payload_bytes=40 * 1024, timestamp=None):
    build = cli._build_analyzer
    calls = []

    def enriched(config):
        analyzer = build(config)
        analyze = analyzer.analyze_prebuilt_ir

        def run(ir, context, **kwargs):
            calls.append(ir.file_url)
            findings = analyze(ir, context, **kwargs)
            for finding in findings:
                finding.metadata["fixture_enriched_context"] = "x" * payload_bytes
                if timestamp is not None:
                    finding.created_at = timestamp
            return findings

        analyzer.analyze_prebuilt_ir = run
        return analyzer

    monkeypatch.setattr(cli, "_build_analyzer", enriched)
    return calls


async def test_native_legacy_checkpoint_cap_and_terminal_finding_parity(tmp_path, monkeypatch):
    paths, config = _case(tmp_path)
    _enriched_analyzer(monkeypatch)
    cap = 64 * 1024
    monkeypatch.setattr(storage, "_MAX_CHECKPOINT_BYTES", cap)
    observe = cli.observe_local_checkpoint
    checkpoints = []

    @contextmanager
    def capture(generation):
        with observe(generation):
            yield
        checkpoints.append(_sealed_checkpoint(config))

    monkeypatch.setattr(cli, "observe_local_checkpoint", capture)
    report = await _run(paths, config)
    assert len(report.findings) == len(paths)
    assert sum(len(row.model_dump_json()) for row in report.findings) > cap
    analyzed = [cp for cp in checkpoints if cp.finding_blocks]
    assert any(cp.schema_version == 3 for cp in analyzed)
    assert analyzed[-1].schema_version == 4
    assert all(cp.findings == [] for cp in analyzed)
    assert all(len(cp.model_dump_json(indent=2).encode()) < cap for cp in checkpoints)
    assert "findings" not in analyzed[-1].terminal_analysis_snapshot.model_dump()

    store = storage.FindingStore(config.cache_dir / config.job_id)
    hydrated = await store.get_checkpoint()
    assert _projection(hydrated.terminal_analysis_snapshot.findings) == _projection(report.findings)
    assert storage._MAX_CHECKPOINT_BYTES == cap


async def test_legacy_referenced_resume_reuses_completed_pages_without_duplicate_analysis(
    tmp_path, monkeypatch,
):
    paths, config = _case(tmp_path)
    calls = _enriched_analyzer(monkeypatch, payload_bytes=128)
    observe = cli.observe_local_checkpoint

    @contextmanager
    def interrupt_after_first_group(generation):
        with observe(generation):
            yield
        checkpoint = _sealed_checkpoint(config)
        if checkpoint.finding_blocks:
            raise asyncio.CancelledError("after first durable legacy finding group")

    monkeypatch.setattr(cli, "observe_local_checkpoint", interrupt_after_first_group)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    first = _sealed_checkpoint(config)
    assert first.schema_version == 3
    assert len(first.stage_state["analyze_complete_assets"]) == 1
    original_blocks = first.finding_blocks
    first_call = calls[0]
    resumed_progress = []

    @contextmanager
    def capture_progress(generation):
        with observe(generation):
            yield
        checkpoint = _sealed_checkpoint(config)
        if checkpoint.schema_version == 3:
            resumed_progress.append(checkpoint)

    monkeypatch.setattr(cli, "observe_local_checkpoint", capture_progress)
    config.resume = True
    report = await _run(paths, config)
    assert calls.count(first_call) == 1 and len(calls) == len(paths)
    assert len(report.findings) == len(paths)
    assert len({finding.id for finding in report.findings}) == len(paths)
    assert resumed_progress
    assert all(cp.finding_blocks[:len(original_blocks)] == original_blocks for cp in resumed_progress)
    assert _sealed_checkpoint(config).schema_version == 4


@pytest.mark.parametrize("terminal", [False, True])
async def test_completed_inline_checkpoint_migrates_without_analysis_replay(
    tmp_path, monkeypatch, terminal,
):
    paths, config = _case(tmp_path, count=2)
    calls = _enriched_analyzer(
        monkeypatch, payload_bytes=128,
        timestamp=datetime(2026, 11, 3, 4, 5, 6, 654321, tzinfo=timezone(timedelta(hours=5, minutes=45))),
    )
    native_write = storage.FindingStore.store_checkpoint
    observe = cli.observe_local_checkpoint

    async def legacy_write(store, checkpoint):
        return await native_write(store, checkpoint)

    @contextmanager
    def stop_after_completed_checkpoint(generation):
        with observe(generation):
            yield
        checkpoint = _sealed_checkpoint(config)
        if checkpoint.stage == "analyze" and bool(checkpoint.terminal_analysis_snapshot) is terminal:
            raise asyncio.CancelledError("retain the old inline checkpoint")

    # The pinned injected-storage compatibility path produces authentic v1/v2
    # checkpoints exactly as older native legacy execution did.
    monkeypatch.setattr(storage.FindingStore, "store_checkpoint", legacy_write)
    monkeypatch.setattr(cli, "observe_local_checkpoint", stop_after_completed_checkpoint)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    old = _sealed_checkpoint(config)
    assert old.schema_version == (2 if terminal else 1)
    original = [
        (f.id, f.extracted_value, f.metadata["fixture_enriched_context"], f.created_at.isoformat())
        for f in old.findings
    ]
    assert len(original) == len(paths)

    monkeypatch.setattr(storage.FindingStore, "store_checkpoint", native_write)
    monkeypatch.setattr(cli, "observe_local_checkpoint", observe)
    config.resume = True
    report = await _run(paths, config)
    assert len(calls) == len(paths)
    assert [
        (f.id, f.extracted_value, f.metadata["fixture_enriched_context"], f.created_at.isoformat())
        for f in report.findings
    ] == original
    assert _sealed_checkpoint(config).schema_version == 4


async def test_failed_legacy_publication_retains_referenced_terminal_checkpoint(tmp_path, monkeypatch):
    paths, config = _case(tmp_path, count=1)
    _enriched_analyzer(monkeypatch, payload_bytes=128)
    observed = []

    async def fail_publication(store, report, **_kwargs):
        checkpoint = await store.get_checkpoint(referenced_findings=True)
        assert checkpoint.schema_version == 4 and checkpoint.findings == []
        observed.append((checkpoint.model_dump(mode="json"), _projection(report.findings)))
        raise OSError("fixture report publication failed")

    monkeypatch.setattr(storage.FindingStore, "store_report", fail_publication)
    returned = await _run(paths, config)
    assert not cli.is_canonical_report(returned)
    assert len(observed) == 1
    assert _sealed_checkpoint(config).model_dump(mode="json") == observed[0][0]
    store = storage.FindingStore(config.cache_dir / config.job_id)
    restored = await store.get_checkpoint()
    assert _projection(restored.terminal_analysis_snapshot.findings) == observed[0][1]
