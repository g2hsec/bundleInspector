"""RED contracts for remote stage checkpoint durability and bounded work."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import math
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal

import pytest

import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.asset_stage_scheduler import (
    AssetStageCheckpointProjectionV2,
    AssetStageFailureKindV2,
    AssetStageTerminalKindV2,
    AssetStageTerminalOutcomeV2,
    AssetStageV2,
    AssetStageWorkItemV2,
)
from bundleInspector.core.checkpoint_schedule import DurableCheckpointSchedule
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.resume_policy import (
    build_remote_resume_signature,
    build_stage_state_with_resume_signature,
)
from bundleInspector.normalizer.beautify import Beautifier
from bundleInspector.parser.js_parser import ParseResult
from bundleInspector.storage.finding_store import CheckpointSizeLimitError
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
    PipelineCheckpoint,
    Report,
    Severity,
)

StageProbe = Literal["download", "normalize", "parse", "serial_analyze"]

_PROGRESS_KEYS: dict[StageProbe, str] = {
    "download": "download_complete_ref_keys",
    "normalize": "normalize_complete_hashes",
    "parse": "parse_complete_hashes",
    "serial_analyze": "analyze_complete_hashes",
}
_PREDECESSOR_STAGES: dict[StageProbe, str] = {
    "download": PipelineStage.CRAWL.value,
    "normalize": PipelineStage.DOWNLOAD.value,
    "parse": PipelineStage.NORMALIZE.value,
    "serial_analyze": PipelineStage.PARSE.value,
}
_TERMINAL_STAGES: dict[StageProbe, str] = {
    "download": PipelineStage.DOWNLOAD.value,
    "normalize": PipelineStage.NORMALIZE.value,
    "parse": PipelineStage.PARSE.value,
    "serial_analyze": PipelineStage.ANALYZE.value,
}
_BOUNDARIES = {
    50: [1, 2, 4, 8, 16, 32, 50],
    100: [1, 2, 4, 8, 16, 32, 64, 100],
}
_EXPECTED_STRUCTURED_WORK: dict[StageProbe, dict[int, int]] = {
    "download": {50: 576, 100: 1254},
    "normalize": {50: 463, 100: 1027},
    "parse": {50: 463, 100: 1027},
    "serial_analyze": {50: 576, 100: 1254},
}


def _config(
    root: Path,
    job_id: str,
    *,
    max_js_files: int = 128,
    max_concurrent: int = 4,
) -> Config:
    config = Config(
        cache_dir=root,
        job_id=job_id,
        crawler=CrawlerConfig(
            max_js_files=max_js_files,
            max_concurrent=max_concurrent,
            max_retries=0,
            rate_limit=0,
            use_headless=False,
        ),
    )
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    return config


def _assets(count: int, *, prefix: str = "asset") -> list[JSAsset]:
    assets: list[JSAsset] = []
    for index in range(count):
        asset = JSAsset(
            url=f"https://example.test/{prefix}-{index:03d}.js",
            content=f'fetch("/api/{prefix}-{index:03d}");'.encode(),
        )
        asset.compute_hash()
        assets.append(asset)
    return assets


def _parse_result() -> ParseResult:
    return ParseResult(
        success=True,
        ast={"type": "Program", "sourceType": "script", "body": []},
        errors=[],
        partial=False,
        parser_used="test-parser",
    )


def _finding(file_url: str, file_hash: str, extracted_value: str) -> Finding:
    return Finding(
        id=f"finding-{file_hash[:16]}",
        rule_id="remote-checkpoint-probe",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Remote checkpoint probe",
        evidence=Evidence(
            file_url=file_url,
            file_hash=file_hash,
            line=1,
            column=0,
        ),
        extracted_value=extracted_value,
    )


def _asset_stage_outcome(
    item: AssetStageWorkItemV2,
    *,
    result: Any = None,
    terminal_kind: AssetStageTerminalKindV2 = AssetStageTerminalKindV2.COMPLETED,
) -> AssetStageTerminalOutcomeV2:
    failure_kind = (
        AssetStageFailureKindV2.NONE
        if terminal_kind is AssetStageTerminalKindV2.COMPLETED
        else AssetStageFailureKindV2.HARD_TIMEOUT
        if terminal_kind is AssetStageTerminalKindV2.HARD_TIMEOUT
        else AssetStageFailureKindV2.TASK_EXCEPTION
    )
    completed_passes = (
        item.required_passes
        if terminal_kind is AssetStageTerminalKindV2.COMPLETED
        else ()
    )
    pending_passes = (
        ()
        if terminal_kind is AssetStageTerminalKindV2.COMPLETED
        else item.required_passes
    )
    checkpoint = AssetStageCheckpointProjectionV2(
        job_id=item.job_id,
        asset_ref=item.asset_ref,
        content_ref=item.content_ref,
        stage=item.stage,
        attempt=item.attempt,
        required_passes=item.required_passes,
        completed_passes=completed_passes,
        pending_passes=pending_passes,
        checkpoint_generation=item.checkpoint_generation,
        input_bytes=item.input_bytes,
        complexity_estimate=item.complexity_estimate,
        cost_class=item.cost_class,
        soft_deadline=item.soft_deadline,
        hard_deadline=item.hard_deadline,
        soft_budget_ms=math.ceil(item.soft_deadline * 1000),
        hard_budget_ms=math.ceil(item.hard_deadline * 1000),
        profile_revision=item.profile_revision,
        profile_fingerprint=item.profile_fingerprint,
        elapsed_ms=10,
        retry_count=0,
        soft_deadline_reached=False,
        terminal_kind=terminal_kind,
        failure_kind=failure_kind,
    )
    return AssetStageTerminalOutcomeV2(
        item=item,
        terminal_kind=terminal_kind,
        failure_kind=failure_kind,
        checkpoint=checkpoint,
        result=result,
    )


async def _noop_async(*_args: Any, **_kwargs: Any) -> None:
    return None


def _install_checkpoint_capture(
    orchestrator: Orchestrator,
    monkeypatch: pytest.MonkeyPatch,
) -> list[PipelineCheckpoint]:
    assert orchestrator._finding_store is not None
    checkpoints: list[PipelineCheckpoint] = []

    async def _capture(checkpoint: PipelineCheckpoint) -> Path:
        checkpoints.append(checkpoint.model_copy(deep=True))
        return orchestrator._finding_store.base_path / "checkpoint.json"

    monkeypatch.setattr(orchestrator._finding_store, "store_checkpoint", _capture)
    return checkpoints


def _install_rate_limiter_noops(
    orchestrator: Orchestrator,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(orchestrator.rate_limiter, "acquire", _noop_async)
    monkeypatch.setattr(orchestrator.rate_limiter, "record_success", _noop_async)


def _install_serial_analysis(
    orchestrator: Orchestrator,
    assets: list[JSAsset],
    monkeypatch: pytest.MonkeyPatch,
    *,
    hard_failure_at: int | None = None,
    ordinary_failure_at: int | None = None,
    failure: BaseException | None = None,
) -> None:
    calls = 0
    for asset in assets:
        asset.parse_success = True
        orchestrator._parse_results[asset.content_hash] = _parse_result()

    monkeypatch.setattr(orchestrator.rule_engine, "register_defaults", lambda: None)
    monkeypatch.setattr(
        orchestrator.ir_builder,
        "build",
        lambda *_args, **_kwargs: SimpleNamespace(partial=False, errors=[]),
    )
    monkeypatch.setattr(
        orchestrator,
        "_annotate_finding_metadata",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        orchestrator,
        "_apply_artifact_mappings",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        orchestrator._analyzer,
        "_analyze_virtual_sources",
        lambda *_args, **_kwargs: [],
    )

    def _analyze(_ir: Any, context: Any) -> list[Finding]:
        nonlocal calls
        calls += 1
        if hard_failure_at is not None and calls == hard_failure_at:
            assert failure is not None
            raise failure
        if ordinary_failure_at is not None and calls == ordinary_failure_at:
            assert isinstance(failure, Exception)
            raise failure
        index = context.file_url.rsplit("-", 1)[-1].split(".", 1)[0]
        return [
            _finding(
                context.file_url,
                context.file_hash,
                f"/api/replay-{index}",
            )
        ]

    monkeypatch.setattr(orchestrator.rule_engine, "analyze", _analyze)


async def _run_stage_probe(
    stage: StageProbe,
    count: int,
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> list[PipelineCheckpoint]:
    config = _config(
        root / f"{stage}-{count}",
        f"remote-{stage}-{count}",
        max_js_files=max(count, 128),
    )
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.test"]
    checkpoints = _install_checkpoint_capture(orchestrator, monkeypatch)

    async def _persist_success(*_args: Any, **_kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(orchestrator, "_persist_asset", _persist_success)

    if stage == "download":
        _install_rate_limiter_noops(orchestrator, monkeypatch)
        refs = [
            JSReference(url=f"https://example.test/download-{index:03d}.js")
            for index in range(count)
        ]

        async def _download(ref: JSReference) -> JSAsset:
            asset = JSAsset(
                url=ref.url,
                content=f'fetch("/api/download/{ref.url[-6:-3]}");'.encode(),
                initiator=ref.initiator,
                load_context=ref.load_context,
                load_method=ref.method,
            )
            asset.compute_hash()
            return asset

        monkeypatch.setattr(orchestrator, "_download_js", _download)
        await orchestrator._stage_download(refs)
        return checkpoints

    assets = _assets(count, prefix=stage)
    if stage == "normalize":
        await orchestrator._stage_normalize(assets)
        return checkpoints

    async def _persist_ast_success(*_args: Any, **_kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(orchestrator, "_persist_ast", _persist_ast_success)
    monkeypatch.setattr(
        orchestrator,
        "_persist_asset_metadata",
        _persist_success,
    )
    monkeypatch.setattr(
        orchestrator.parser,
        "parse",
        lambda *_args, **_kwargs: _parse_result(),
    )
    if stage == "parse":
        await orchestrator._stage_parse(assets)
        return checkpoints

    _install_serial_analysis(orchestrator, assets, monkeypatch)
    await orchestrator._stage_analyze(assets)
    return checkpoints


def _progress_lengths(
    checkpoints: list[PipelineCheckpoint],
    key: str,
) -> list[int]:
    return [
        len(value)
        for checkpoint in checkpoints
        if isinstance((value := checkpoint.stage_state.get(key)), list)
    ]


def _structured_checkpoint_work(
    checkpoints: list[PipelineCheckpoint],
    key: str,
) -> int:
    work = 0
    for checkpoint in checkpoints:
        work += len(checkpoint.js_refs)
        work += len(checkpoint.asset_hashes)
        work += len(checkpoint.findings)
        progress = checkpoint.stage_state.get(key)
        if isinstance(progress, list):
            work += len(progress)
    return work


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stage", "count"),
    [
        ("download", 50),
        ("download", 100),
        ("normalize", 50),
        ("normalize", 100),
        ("parse", 50),
        ("parse", 100),
        ("serial_analyze", 50),
        ("serial_analyze", 100),
    ],
)
async def test_remote_stage_checkpoint_geometry_is_power_of_two_plus_terminal(
    stage: StageProbe,
    count: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    checkpoints = await _run_stage_probe(
        stage,
        count,
        tmp_path,
        monkeypatch,
    )
    boundaries = _BOUNDARIES[count]

    assert {
        "progress": _progress_lengths(checkpoints, _PROGRESS_KEYS[stage]),
        "stages": [checkpoint.stage for checkpoint in checkpoints],
    } == {
        "progress": boundaries,
        "stages": [
            *[_PREDECESSOR_STAGES[stage]] * (len(boundaries) - 1),
            _TERMINAL_STAGES[stage],
        ],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stage",
    ["download", "normalize", "parse", "serial_analyze"],
)
async def test_remote_stage_full_checkpoint_work_and_json_bytes_are_subquadratic(
    stage: StageProbe,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    checkpoints_50 = await _run_stage_probe(
        stage,
        50,
        tmp_path,
        monkeypatch,
    )
    checkpoints_100 = await _run_stage_probe(
        stage,
        100,
        tmp_path,
        monkeypatch,
    )
    work_50 = _structured_checkpoint_work(
        checkpoints_50,
        _PROGRESS_KEYS[stage],
    )
    work_100 = _structured_checkpoint_work(
        checkpoints_100,
        _PROGRESS_KEYS[stage],
    )
    bytes_50 = sum(
        len(checkpoint.model_dump_json().encode("utf-8"))
        for checkpoint in checkpoints_50
    )
    bytes_100 = sum(
        len(checkpoint.model_dump_json().encode("utf-8"))
        for checkpoint in checkpoints_100
    )

    assert {
        "structured_work": (work_50, work_100),
        "json_bytes_subquadratic": bytes_100 < bytes_50 * 3,
    } == {
        "structured_work": (
            _EXPECTED_STRUCTURED_WORK[stage][50],
            _EXPECTED_STRUCTURED_WORK[stage][100],
        ),
        "json_bytes_subquadratic": True,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stage",
    ["download", "normalize", "parse", "serial_analyze"],
)
async def test_remote_all_restored_stage_publishes_one_terminal_snapshot(
    stage: StageProbe,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    orchestrator = Orchestrator(
        _config(tmp_path, f"remote-restored-{stage}")
    )
    orchestrator._seed_urls = ["https://example.test"]
    checkpoints = _install_checkpoint_capture(orchestrator, monkeypatch)
    observe_calls = 0
    acknowledge_calls = 0
    original_observe = DurableCheckpointSchedule.observe
    original_acknowledge = DurableCheckpointSchedule.acknowledge

    def _observe(schedule: DurableCheckpointSchedule) -> bool:
        nonlocal observe_calls
        observe_calls += 1
        return original_observe(schedule)

    def _acknowledge(schedule: DurableCheckpointSchedule) -> None:
        nonlocal acknowledge_calls
        acknowledge_calls += 1
        original_acknowledge(schedule)

    monkeypatch.setattr(DurableCheckpointSchedule, "observe", _observe)
    monkeypatch.setattr(
        DurableCheckpointSchedule,
        "acknowledge",
        _acknowledge,
    )
    assets = _assets(1, prefix=f"restored-{stage}")
    content_hash = assets[0].content_hash
    issue = CompletenessIssue(
        code=f"restored_{stage}_failure",
        stage=_TERMINAL_STAGES[stage],
        message="synthetic restored retryable failure",
        retryable=True,
        affected_count=1,
    )
    orchestrator._completeness_issues.append(issue)
    orchestrator._restored_issue_ids.add(id(issue))
    orchestrator._restored_retryable_issue_ids.add(id(issue))
    retry_barrier = (
        PipelineStage.NORMALIZE.value
        if stage == "serial_analyze"
        else _PREDECESSOR_STAGES[stage]
    )
    orchestrator._retry_barriers.add(retry_barrier)

    if stage == "download":
        _install_rate_limiter_noops(orchestrator, monkeypatch)
        ref = JSReference(url=assets[0].url)

        async def _unexpected_download(_ref: JSReference) -> JSAsset:
            raise AssertionError("restored download work must remain skipped")

        monkeypatch.setattr(
            orchestrator,
            "_download_js",
            _unexpected_download,
        )
        await orchestrator._stage_download(
            [ref],
            existing_assets=assets,
            completed_urls={
                orchestrator._download_ref_identity(ref)
            },
        )
    elif stage == "normalize":
        await orchestrator._stage_normalize(
            assets,
            processed_hashes={content_hash},
        )
    elif stage == "parse":
        orchestrator._parse_results[content_hash] = _parse_result()
        await orchestrator._stage_parse(
            assets,
            processed_hashes={content_hash},
        )
    else:
        assets[0].parse_success = True
        orchestrator._parse_results[content_hash] = _parse_result()
        await orchestrator._stage_analyze(
            assets,
            existing_findings=[
                _finding(
                    assets[0].url,
                    content_hash,
                    "/api/restored",
                )
            ],
            processed_hashes={content_hash},
        )

    assert {
        "checkpoint_count": len(checkpoints),
        "stage": checkpoints[0].stage if checkpoints else None,
        "progress": (
            checkpoints[0].stage_state.get(_PROGRESS_KEYS[stage])
            if checkpoints
            else None
        ),
        "observe_calls": observe_calls,
        "acknowledge_calls": acknowledge_calls,
        "retry_barrier_active": (
            retry_barrier in orchestrator._retry_barriers
        ),
        "restored_issue_codes": [
            item.code
            for item in checkpoints[0].completeness.issues
        ] if checkpoints else None,
    } == {
        "checkpoint_count": 1,
        "stage": _TERMINAL_STAGES[stage],
        "progress": [content_hash]
        if stage != "download"
        else [
            orchestrator._download_ref_identity(
                JSReference(url=assets[0].url)
            )
        ],
        "observe_calls": 0,
        "acknowledge_calls": 0,
        "retry_barrier_active": False,
        "restored_issue_codes": [],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stage",
    ["download", "normalize", "parse", "serial_analyze"],
)
async def test_remote_stage_without_writer_never_claims_durable_progress(
    stage: StageProbe,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    orchestrator = Orchestrator(
        _config(tmp_path, f"remote-no-writer-{stage}")
    )
    orchestrator._seed_urls = ["https://example.test"]
    orchestrator._finding_store = None
    observe_calls = 0
    acknowledge_calls = 0
    checkpoint_calls = 0

    original_observe = DurableCheckpointSchedule.observe
    original_acknowledge = DurableCheckpointSchedule.acknowledge

    def _observe(schedule: DurableCheckpointSchedule) -> bool:
        nonlocal observe_calls
        observe_calls += 1
        return original_observe(schedule)

    def _acknowledge(schedule: DurableCheckpointSchedule) -> None:
        nonlocal acknowledge_calls
        acknowledge_calls += 1
        original_acknowledge(schedule)

    async def _checkpoint(*_args: Any, **_kwargs: Any) -> None:
        nonlocal checkpoint_calls
        checkpoint_calls += 1

    async def _persist_success(*_args: Any, **_kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(DurableCheckpointSchedule, "observe", _observe)
    monkeypatch.setattr(
        DurableCheckpointSchedule,
        "acknowledge",
        _acknowledge,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _checkpoint)
    monkeypatch.setattr(orchestrator, "_persist_asset", _persist_success)

    assets = _assets(1, prefix=f"no-writer-{stage}")
    if stage == "download":
        _install_rate_limiter_noops(orchestrator, monkeypatch)
        ref = JSReference(url=assets[0].url)

        async def _download(_ref: JSReference) -> JSAsset:
            return assets[0]

        monkeypatch.setattr(orchestrator, "_download_js", _download)
        result = await orchestrator._stage_download([ref])
        assert len(result) == 1
    elif stage == "normalize":
        await orchestrator._stage_normalize(assets)
    elif stage == "parse":
        monkeypatch.setattr(
            orchestrator.parser,
            "parse",
            lambda *_args, **_kwargs: _parse_result(),
        )
        monkeypatch.setattr(
            orchestrator,
            "_persist_ast",
            _persist_success,
        )
        monkeypatch.setattr(
            orchestrator,
            "_persist_asset_metadata",
            _persist_success,
        )
        await orchestrator._stage_parse(assets)
    else:
        _install_serial_analysis(orchestrator, assets, monkeypatch)
        assert len(await orchestrator._stage_analyze(assets)) == 1

    assert {
        "observe_calls": observe_calls,
        "acknowledge_calls": acknowledge_calls,
        "checkpoint_calls": checkpoint_calls,
    } == {
        "observe_calls": 0,
        "acknowledge_calls": 0,
        "checkpoint_calls": 0,
    }


@pytest.mark.asyncio
async def test_remote_descriptor_download_bounds_tasks_and_exact_reads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = 100
    max_concurrent = 3
    config = _config(
        tmp_path,
        "remote-descriptor-concurrency",
        max_js_files=count,
        max_concurrent=max_concurrent,
    )
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.test"]
    contents = {
        hashlib.sha256(body).hexdigest(): body
        for body in (
            f'fetch("/api/descriptor-{index:03d}");'.encode()
            for index in range(count)
        )
    }
    active_reads = 0
    peak_active_reads = 0

    class _ExactBodyStore:
        async def get_js_exact(
            self,
            content_hash: str,
            expected_size: int,
        ) -> bytes | None:
            nonlocal active_reads, peak_active_reads
            active_reads += 1
            peak_active_reads = max(peak_active_reads, active_reads)
            try:
                await asyncio.sleep(0)
                body = contents.get(content_hash)
                assert body is not None
                assert len(body) == expected_size
                return body
            finally:
                active_reads -= 1

    orchestrator.__dict__["_artifact_store"] = _ExactBodyStore()

    async def _success(*_args: Any, **_kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(orchestrator, "_persist_asset", _success)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _success)
    refs = [
        JSReference(
            url=f"https://example.test/descriptor-{index:03d}.js",
            method=LoadMethod.NETWORK_CAPTURE,
            body_ref=JSReferenceBodyRef(
                kind="captured_bytes",
                sha256=digest,
                plaintext_size=len(body),
            ),
        )
        for index, (digest, body) in enumerate(contents.items())
    ]

    original_create_task = asyncio.create_task
    owned_tasks: list[asyncio.Task[Any]] = []
    peak_owned_tasks = 0

    def _tracked_create_task(
        coroutine: Any,
        *args: Any,
        **kwargs: Any,
    ) -> asyncio.Task[Any]:
        nonlocal peak_owned_tasks
        task = original_create_task(coroutine, *args, **kwargs)
        owned_tasks.append(task)
        peak_owned_tasks = max(
            peak_owned_tasks,
            sum(not candidate.done() for candidate in owned_tasks),
        )
        return task

    monkeypatch.setattr(
        orchestrator_module.asyncio,
        "create_task",
        _tracked_create_task,
    )

    assets = await orchestrator._stage_download(refs)

    assert len(assets) == count
    assert peak_active_reads <= max_concurrent
    assert peak_owned_tasks <= max_concurrent + 1
    assert all(task.done() for task in owned_tasks)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        RuntimeError("synthetic remote checkpoint writer failure"),
        CheckpointSizeLimitError(
            envelope_bytes=67_108_865,
            max_bytes=67_108_864,
        ),
    ],
    ids=["generic", "size-limit"],
)
async def test_remote_checkpoint_writer_failure_is_primary_once_without_ack(
    failure: Exception,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(
        _config(tmp_path, "remote-writer-primary", max_js_files=3)
    )
    orchestrator._seed_urls = ["https://example.test"]
    _install_rate_limiter_noops(orchestrator, monkeypatch)
    refs = [
        JSReference(url=f"https://example.test/writer-{index}.js")
        for index in range(3)
    ]

    async def _download(ref: JSReference) -> JSAsset:
        asset = JSAsset(url=ref.url, content=ref.url.encode())
        asset.compute_hash()
        return asset

    async def _persist_success(*_args: Any, **_kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(orchestrator, "_download_js", _download)
    monkeypatch.setattr(orchestrator, "_persist_asset", _persist_success)
    assert orchestrator._finding_store is not None
    previous = PipelineCheckpoint(
        schema_version=2,
        job_id=orchestrator.job_id,
        seed_urls=orchestrator._seed_urls,
        stage=PipelineStage.CRAWL.value,
    )
    previous_path = await orchestrator._finding_store.store_checkpoint(previous)
    previous_bytes = previous_path.read_bytes()
    orchestrator._checkpoint_snapshot = previous
    writer_calls = 0
    acknowledge_calls = 0

    async def _fail_writer(_checkpoint: PipelineCheckpoint) -> Path:
        nonlocal writer_calls
        writer_calls += 1
        raise failure

    original_acknowledge = DurableCheckpointSchedule.acknowledge

    def _record_acknowledge(schedule: DurableCheckpointSchedule) -> None:
        nonlocal acknowledge_calls
        acknowledge_calls += 1
        original_acknowledge(schedule)

    monkeypatch.setattr(
        orchestrator._finding_store,
        "store_checkpoint",
        _fail_writer,
    )
    monkeypatch.setattr(
        DurableCheckpointSchedule,
        "acknowledge",
        _record_acknowledge,
    )

    caught: BaseException | None = None
    try:
        await orchestrator._stage_download(refs)
    except BaseException as exc:
        caught = exc

    assert {
        "same_failure": caught is failure,
        "writer_calls": writer_calls,
        "acknowledge_calls": acknowledge_calls,
        "same_snapshot": orchestrator._checkpoint_snapshot is previous,
        "same_bytes": previous_path.read_bytes() == previous_bytes,
    } == {
        "same_failure": True,
        "writer_calls": 1,
        "acknowledge_calls": 0,
        "same_snapshot": True,
        "same_bytes": True,
    }


@pytest.mark.asyncio
async def test_remote_checkpoint_failure_aborts_before_report_finalization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(
        _config(tmp_path, "remote-writer-stops-report", max_js_files=1)
    )
    failure = CheckpointSizeLimitError(
        envelope_bytes=67_108_865,
        max_bytes=67_108_864,
    )
    writer_calls = 0
    report_calls = 0

    async def _crawl(*_args: Any, **_kwargs: Any) -> list[JSReference]:
        return []

    async def _fail_writer(_checkpoint: PipelineCheckpoint) -> Path:
        nonlocal writer_calls
        writer_calls += 1
        raise failure

    async def _report(*_args: Any, **_kwargs: Any) -> Report:
        nonlocal report_calls
        report_calls += 1
        return Report(job_id=orchestrator.job_id)

    assert orchestrator._finding_store is not None
    monkeypatch.setattr(orchestrator, "_stage_crawl", _crawl)
    monkeypatch.setattr(orchestrator, "_stage_report", _report)
    monkeypatch.setattr(
        orchestrator._finding_store,
        "store_checkpoint",
        _fail_writer,
    )

    caught: BaseException | None = None
    try:
        await orchestrator.run(["https://example.test"])
    except BaseException as exc:
        caught = exc

    assert {
        "same_failure": caught is failure,
        "writer_calls": writer_calls,
        "report_calls": report_calls,
    } == {
        "same_failure": True,
        "writer_calls": 1,
        "report_calls": 0,
    }


@pytest.mark.asyncio
async def test_remote_download_hard_death_writes_no_checkpoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _HardProcessDeath(BaseException):
        pass

    orchestrator = Orchestrator(_config(tmp_path, "remote-hard-death"))
    orchestrator._seed_urls = ["https://example.test"]
    _install_rate_limiter_noops(orchestrator, monkeypatch)
    failure = _HardProcessDeath()
    checkpoint_calls = 0
    owned_tasks: list[asyncio.Task[Any]] = []

    async def _die(_ref: JSReference) -> JSAsset:
        raise failure

    async def _capture_checkpoint(*_args: Any, **_kwargs: Any) -> bool:
        nonlocal checkpoint_calls
        checkpoint_calls += 1
        return True

    original_create_task = asyncio.create_task

    def _capture_task(
        coroutine: Any,
        *args: Any,
        **kwargs: Any,
    ) -> asyncio.Task[Any]:
        task = original_create_task(coroutine, *args, **kwargs)
        owned_tasks.append(task)
        return task

    monkeypatch.setattr(orchestrator, "_download_js", _die)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _capture_checkpoint)
    monkeypatch.setattr(
        orchestrator_module.asyncio,
        "create_task",
        _capture_task,
    )

    caught: BaseException | None = None
    try:
        await orchestrator._stage_download(
            [JSReference(url="https://example.test/hard-death.js")]
        )
    except BaseException as exc:
        caught = exc

    assert {
        "same_failure": caught is failure,
        "checkpoint_calls": checkpoint_calls,
        "all_owned_done": all(task.done() for task in owned_tasks),
        "client_closed": orchestrator._download_client is None,
    } == {
        "same_failure": True,
        "checkpoint_calls": 0,
        "all_owned_done": True,
        "client_closed": True,
    }


@pytest.mark.asyncio
async def test_remote_download_marker_requires_durable_asset_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "remote-download-authority"))
    orchestrator._seed_urls = ["https://example.test"]
    _install_rate_limiter_noops(orchestrator, monkeypatch)
    ref = JSReference(url="https://example.test/persist-download.js")
    ref_key = orchestrator._download_ref_identity(ref)
    states: list[dict[str, Any]] = []
    persistence_failure = RuntimeError("synthetic asset metadata failure")

    async def _download(candidate: JSReference) -> JSAsset:
        asset = JSAsset(
            url=candidate.url,
            content=b'fetch("/api/download-persistence");',
        )
        asset.compute_hash()
        return asset

    async def _fail_metadata(_asset: JSAsset) -> None:
        raise persistence_failure

    async def _capture_checkpoint(
        _stage: Any,
        _seed_urls: list[str],
        *,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> bool:
        states.append(copy.deepcopy(stage_state or {}))
        return True

    assert orchestrator._artifact_store is not None
    monkeypatch.setattr(orchestrator, "_download_js", _download)
    monkeypatch.setattr(
        orchestrator._artifact_store,
        "store_asset_meta",
        _fail_metadata,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _capture_checkpoint)

    await orchestrator._stage_download([ref])

    assert states
    assert states[-1] == {
        "download_complete_ref_keys_version": 1,
        "download_complete_ref_keys": [],
    }
    assert ref_key not in orchestrator._download_stage_state.get(
        "download_complete_ref_keys",
        [],
    )
    assert "download_complete_urls" not in orchestrator._download_stage_state
    assert any(
        issue.code == "asset_persistence_failed"
        and issue.stage == PipelineStage.DOWNLOAD.value
        and issue.retryable
        for issue in orchestrator._completeness_issues
    )


@pytest.mark.asyncio
async def test_remote_normalize_marker_requires_durable_asset_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "remote-normalize-authority"))
    orchestrator._seed_urls = ["https://example.test"]
    asset = _assets(1, prefix="normalize-authority")[0]
    states: list[dict[str, Any]] = []

    async def _fail_metadata(_asset: JSAsset) -> None:
        raise RuntimeError("synthetic normalized metadata failure")

    async def _capture_checkpoint(
        _stage: Any,
        _seed_urls: list[str],
        *,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> bool:
        states.append(copy.deepcopy(stage_state or {}))
        return True

    assert orchestrator._artifact_store is not None
    monkeypatch.setattr(
        orchestrator._artifact_store,
        "store_asset_meta",
        _fail_metadata,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _capture_checkpoint)

    await orchestrator._stage_normalize([asset])

    assert states
    assert states[-1]["normalize_complete_hashes"] == []
    assert asset.content_hash not in orchestrator._normalize_stage_state.get(
        "normalize_complete_hashes",
        [],
    )
    assert any(
        issue.code == "asset_persistence_failed"
        and issue.stage == PipelineStage.NORMALIZE.value
        and issue.retryable
        for issue in orchestrator._completeness_issues
    )


@pytest.mark.asyncio
async def test_remote_parse_marker_requires_durable_ast_and_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "remote-parse-authority"))
    orchestrator._seed_urls = ["https://example.test"]
    asset = _assets(1, prefix="parse-authority")[0]
    states: list[dict[str, Any]] = []

    async def _fail_ast(_ast: dict[str, Any], _content_hash: str) -> str:
        raise RuntimeError("synthetic AST persistence failure")

    async def _capture_checkpoint(
        _stage: Any,
        _seed_urls: list[str],
        *,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> bool:
        states.append(copy.deepcopy(stage_state or {}))
        return True

    assert orchestrator._artifact_store is not None
    monkeypatch.setattr(orchestrator._artifact_store, "store_ast", _fail_ast)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _capture_checkpoint)

    await orchestrator._stage_parse([asset])

    assert states
    assert states[-1]["parse_complete_hashes"] == []
    assert asset.ast_hash is None
    assert asset.content_hash not in orchestrator._parse_stage_state.get(
        "parse_complete_hashes",
        [],
    )
    assert any(
        issue.code == "ast_persistence_failed"
        and issue.stage == PipelineStage.PARSE.value
        and issue.retryable
        for issue in orchestrator._completeness_issues
    )


def _resume_state(config: Config, state: dict[str, Any]) -> dict[str, Any]:
    return build_stage_state_with_resume_signature(
        state,
        build_remote_resume_signature(config),
    )


def test_asset_stage_refs_are_order_independent_and_distinguish_duplicate_content(
    tmp_path: Path,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "stable-asset-stage-ref"))
    first, duplicate = _assets(2, prefix="stable-ref")
    duplicate.content = first.content
    duplicate.compute_hash()

    first_item = orchestrator._build_asset_stage_work_item(
        first,
        stage=AssetStageV2.PARSE,
        required_passes=("parse",),
    )
    repeated_item = orchestrator._build_asset_stage_work_item(
        first,
        stage=AssetStageV2.PARSE,
        required_passes=("parse",),
    )
    duplicate_item = orchestrator._build_asset_stage_work_item(
        duplicate,
        stage=AssetStageV2.PARSE,
        required_passes=("parse",),
    )

    assert repeated_item.asset_ref == first_item.asset_ref
    assert duplicate_item.asset_ref != first_item.asset_ref
    assert duplicate_item.content_ref == first_item.content_ref


@pytest.mark.asyncio
async def test_nonretryable_timeout_resume_preserves_completed_hashes_and_findings(
    tmp_path: Path,
) -> None:
    seed_url = "https://example.test"
    config = _config(tmp_path, "remote-timeout-preserves-frontier")
    config.resume = True
    initial = Orchestrator(config)
    initial._seed_urls = [seed_url]
    assets = _assets(2, prefix="timeout-frontier")
    completed_finding = _finding(
        assets[1].url,
        assets[1].content_hash,
        "/api/preserved-sibling",
    )
    completed_item = initial._build_asset_stage_work_item(
        assets[1],
        stage=AssetStageV2.ANALYZE,
        required_passes=("analyze", "parse"),
    )
    timeout_item = initial._build_asset_stage_work_item(
        assets[0],
        stage=AssetStageV2.ANALYZE,
        required_passes=("analyze", "parse"),
    )
    completed = _asset_stage_outcome(
        completed_item,
        result=(1, True, [], None, "test-parser", [], [], {}, ()),
    )
    timeout = _asset_stage_outcome(
        timeout_item,
        terminal_kind=AssetStageTerminalKindV2.HARD_TIMEOUT,
    )
    issue = CompletenessIssue(
        code="parallel_worker_timeout",
        stage=PipelineStage.ANALYZE.value,
        message="Asset analysis exceeded its isolated hard deadline",
        retryable=False,
        affected_count=1,
    )
    assert initial._finding_store is not None
    await initial._finding_store.store_checkpoint(
        PipelineCheckpoint(
            schema_version=2,
            job_id=initial.job_id,
            seed_urls=[seed_url],
            stage=PipelineStage.ANALYZE.value,
            asset_hashes=[asset.content_hash for asset in assets],
            findings=[completed_finding],
            stage_state=_resume_state(
                config,
                {
                    "analyze_complete_hashes": [assets[1].content_hash],
                    "analyze_asset_stage_outcomes_v2": [
                        timeout.checkpoint.model_dump(mode="json"),
                        completed.checkpoint.model_dump(mode="json"),
                    ],
                },
            ),
            completeness=AnalysisCompleteness(issues=[issue]),
        )
    )

    resumed = Orchestrator(config)
    checkpoint = await resumed._load_checkpoint([seed_url])

    assert checkpoint is not None
    assert checkpoint.stage_state["analyze_complete_hashes"] == [
        assets[1].content_hash
    ]
    assert checkpoint.findings == [completed_finding]
    assert checkpoint.completeness.issues[0].retryable is False


@pytest.mark.asyncio
@pytest.mark.parametrize("missing_part", ["metadata", "source"])
async def test_remote_missing_restored_artifact_reopens_download_work(
    missing_part: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_url = "https://example.test"
    asset_url = f"{seed_url}/missing-{missing_part}.js"
    source = b'fetch("/api/restored-artifact");'
    config = _config(
        tmp_path,
        f"remote-missing-{missing_part}",
        max_js_files=4,
    )
    config.resume = True
    initial = Orchestrator(config)
    initial._seed_urls = [seed_url]
    assert initial._artifact_store is not None
    assert initial._finding_store is not None
    ref = JSReference(url=asset_url)
    asset = JSAsset(url=asset_url, content=source)
    asset.compute_hash()
    await initial._artifact_store.store_js(source, asset_url)
    if missing_part == "source":
        await initial._artifact_store.store_asset_meta(asset)
        source_path = (
            initial._artifact_store.base_path
            / "js"
            / f"{asset.content_hash}.js"
        )
        source_path.unlink()

    await initial._finding_store.store_checkpoint(
        PipelineCheckpoint(
            schema_version=2,
            job_id=config.job_id or "",
            seed_urls=[seed_url],
            stage=PipelineStage.DOWNLOAD.value,
            js_refs=[ref],
            asset_hashes=[asset.content_hash],
            stage_state=_resume_state(
                config,
                {
                    "download_complete_ref_keys_version": 1,
                    "download_complete_ref_keys": [
                        initial._download_ref_identity(ref)
                    ],
                },
            ),
        )
    )

    resumed = Orchestrator(config)
    download_calls: list[str] = []
    _install_rate_limiter_noops(resumed, monkeypatch)

    async def _download(candidate: JSReference) -> JSAsset:
        download_calls.append(candidate.url)
        restored = JSAsset(url=candidate.url, content=source)
        restored.compute_hash()
        return restored

    monkeypatch.setattr(resumed, "_download_js", _download)
    report = await resumed.run([seed_url])

    assert download_calls == [asset_url]
    assert any(
        finding.category is Category.ENDPOINT
        and finding.extracted_value == "/api/restored-artifact"
        for finding in report.findings
    )


@pytest.mark.asyncio
async def test_remote_uncommitted_normalized_metadata_replays_original_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_url = "https://example.test"
    asset_url = f"{seed_url}/normalize-replay.js"
    original_content = b'const  replayValue=1;\nfetch("/api/original-remote");'
    normalized_content = b'const replayValue = 1;\nfetch("/api/original-remote");\n'
    config = _config(tmp_path, "remote-original-normalize-replay")
    config.resume = True
    config.parser.beautify = True
    initial = Orchestrator(config)
    initial._seed_urls = [seed_url]
    assert initial._artifact_store is not None
    assert initial._finding_store is not None
    ref = JSReference(url=asset_url)
    asset = JSAsset(url=asset_url, content=original_content)
    asset.compute_hash()
    original_hash = asset.content_hash
    await initial._artifact_store.store_js(original_content, asset_url)
    normalized_hash, _ = await initial._artifact_store.store_js(
        normalized_content,
        asset_url,
    )
    asset.content = normalized_content
    asset.size = len(normalized_content)
    asset.normalized_hash = normalized_hash
    await initial._artifact_store.store_asset_meta(asset)
    await initial._finding_store.store_checkpoint(
        PipelineCheckpoint(
            schema_version=2,
            job_id=config.job_id or "",
            seed_urls=[seed_url],
            stage=PipelineStage.DOWNLOAD.value,
            js_refs=[ref],
            asset_hashes=[original_hash],
            stage_state=_resume_state(
                config,
                {
                    "download_complete_ref_keys_version": 1,
                    "download_complete_ref_keys": [
                        initial._download_ref_identity(ref)
                    ],
                    "normalize_complete_hashes": [],
                },
            ),
        )
    )
    observed_inputs: list[str] = []
    original_beautify = Beautifier.beautify

    def _observe_beautify(
        beautifier: Beautifier,
        content: str,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        observed_inputs.append(content)
        return original_beautify(beautifier, content, *args, **kwargs)

    monkeypatch.setattr(Beautifier, "beautify", _observe_beautify)
    resumed = Orchestrator(config)
    report = await resumed.run([seed_url])

    assert observed_inputs
    assert observed_inputs[0] == original_content.decode("utf-8")
    assert report.assets[0].content_hash == original_hash
    assert any(
        finding.extracted_value == "/api/original-remote"
        for finding in report.findings
    )


@pytest.mark.asyncio
async def test_remote_normalized_artifact_never_substitutes_for_missing_original(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_url = "https://example.test"
    asset_url = f"{seed_url}/missing-original.js"
    original_content = b'fetch("/api/reacquired-original");'
    stale_normalized_content = b'fetch("/api/stale-normalized");\n'
    config = _config(tmp_path, "remote-missing-original")
    config.resume = True
    initial = Orchestrator(config)
    initial._seed_urls = [seed_url]
    assert initial._artifact_store is not None
    assert initial._finding_store is not None
    ref = JSReference(url=asset_url)
    asset = JSAsset(url=asset_url, content=original_content)
    asset.compute_hash()
    original_hash = asset.content_hash
    stored_original_hash, _ = await initial._artifact_store.store_js(
        original_content,
        asset_url,
    )
    assert stored_original_hash == original_hash
    normalized_hash, _ = await initial._artifact_store.store_js(
        stale_normalized_content,
        asset_url,
    )
    asset.content = stale_normalized_content
    asset.size = len(stale_normalized_content)
    asset.normalized_hash = normalized_hash
    await initial._artifact_store.store_asset_meta(asset)
    (
        initial._artifact_store.base_path
        / "js"
        / f"{original_hash}.js"
    ).unlink()
    await initial._finding_store.store_checkpoint(
        PipelineCheckpoint(
            schema_version=2,
            job_id=config.job_id or "",
            seed_urls=[seed_url],
            stage=PipelineStage.NORMALIZE.value,
            js_refs=[ref],
            asset_hashes=[original_hash],
            stage_state=_resume_state(
                config,
                {
                    "download_complete_ref_keys_version": 1,
                    "download_complete_ref_keys": [
                        initial._download_ref_identity(ref)
                    ],
                    "normalize_complete_hashes": [original_hash],
                },
            ),
        )
    )

    resumed = Orchestrator(config)
    download_calls: list[str] = []
    _install_rate_limiter_noops(resumed, monkeypatch)

    async def _download(candidate: JSReference) -> JSAsset:
        download_calls.append(candidate.url)
        restored = JSAsset(
            url=candidate.url,
            content=original_content,
        )
        restored.compute_hash()
        return restored

    monkeypatch.setattr(resumed, "_download_js", _download)
    report = await resumed.run([seed_url])
    extracted = {
        finding.extracted_value
        for finding in report.findings
        if finding.category is Category.ENDPOINT
    }

    assert download_calls == [asset_url]
    assert "/api/reacquired-original" in extracted
    assert "/api/stale-normalized" not in extracted


@pytest.mark.asyncio
async def test_remote_missing_original_without_ref_rejects_stale_analysis(
    tmp_path: Path,
) -> None:
    seed_url = "https://example.test"
    asset_url = f"{seed_url}/unrecoverable-original.js"
    original_content = b'fetch("/api/original-unavailable");'
    normalized_content = b'fetch("/api/stale-authority");\n'
    config = _config(tmp_path, "remote-unrecoverable-original")
    config.resume = True
    initial = Orchestrator(config)
    initial._seed_urls = [seed_url]
    assert initial._artifact_store is not None
    assert initial._finding_store is not None
    asset = JSAsset(
        url=asset_url,
        content=original_content,
        parse_success=True,
    )
    asset.compute_hash()
    original_hash = asset.content_hash
    await initial._artifact_store.store_js(
        original_content,
        asset_url,
    )
    normalized_hash, _ = await initial._artifact_store.store_js(
        normalized_content,
        asset_url,
    )
    asset.content = normalized_content
    asset.size = len(normalized_content)
    asset.normalized_hash = normalized_hash
    await initial._artifact_store.store_asset_meta(asset)
    (
        initial._artifact_store.base_path
        / "js"
        / f"{original_hash}.js"
    ).unlink()
    await initial._finding_store.store_checkpoint(
        PipelineCheckpoint(
            schema_version=2,
            job_id=config.job_id or "",
            seed_urls=[seed_url],
            stage=PipelineStage.ANALYZE.value,
            asset_hashes=[original_hash],
            findings=[
                _finding(
                    asset_url,
                    original_hash,
                    "/api/stale-authority",
                )
            ],
            stage_state=_resume_state(
                config,
                {
                    "normalize_complete_hashes": [original_hash],
                    "parse_complete_hashes": [original_hash],
                    "analyze_complete_hashes": [original_hash],
                },
            ),
        )
    )

    report = await Orchestrator(config).run([seed_url])

    assert report.findings == []
    assert any(
        issue.code == "resume_parse_source_missing"
        and issue.retryable
        for issue in report.completeness.issues
    )


@pytest.mark.asyncio
async def test_remote_serial_analyze_handled_failure_is_not_completed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    orchestrator = Orchestrator(_config(tmp_path, "remote-analyze-handled"))
    orchestrator._seed_urls = ["https://example.test"]
    assets = _assets(3, prefix="handled")
    failure = RuntimeError("synthetic handled analysis failure")
    _install_serial_analysis(
        orchestrator,
        assets,
        monkeypatch,
        ordinary_failure_at=3,
        failure=failure,
    )
    snapshots: list[dict[str, Any]] = []

    async def _capture_checkpoint(
        stage: Any,
        _seed_urls: list[str],
        *,
        findings: list[Finding] | None = None,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> bool:
        snapshots.append(
            {
                "stage": stage.value if isinstance(stage, PipelineStage) else str(stage),
                "findings": [
                    finding.model_copy(deep=True)
                    for finding in (findings or [])
                ],
                "state": copy.deepcopy(stage_state or {}),
            }
        )
        return True

    monkeypatch.setattr(orchestrator, "_store_checkpoint", _capture_checkpoint)
    findings = await orchestrator._stage_analyze(assets)
    expected_completed = sorted(asset.content_hash for asset in assets[:2])

    assert len(findings) == 2
    assert snapshots
    assert snapshots[-1]["state"]["analyze_complete_hashes"] == expected_completed
    assert len(snapshots[-1]["findings"]) == 2
    assert any(
        issue.code == "asset_analysis_failed"
        and issue.stage == PipelineStage.ANALYZE.value
        and issue.retryable
        for issue in orchestrator._completeness_issues
    )


@pytest.mark.asyncio
async def test_remote_serial_analyze_hard_death_replays_without_duplication_or_loss(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _HardProcessDeath(BaseException):
        pass

    monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    config = _config(tmp_path, "remote-analyze-hard-death")
    assets = _assets(5, prefix="hard")
    first = Orchestrator(config)
    first._seed_urls = ["https://example.test"]
    failure = _HardProcessDeath()
    _install_serial_analysis(
        first,
        assets,
        monkeypatch,
        hard_failure_at=4,
        failure=failure,
    )
    interrupted_snapshots: list[dict[str, Any]] = []

    async def _capture_interrupted(
        _stage: Any,
        _seed_urls: list[str],
        *,
        findings: list[Finding] | None = None,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> bool:
        interrupted_snapshots.append(
            {
                "findings": [
                    finding.model_copy(deep=True)
                    for finding in (findings or [])
                ],
                "state": copy.deepcopy(stage_state or {}),
            }
        )
        return True

    monkeypatch.setattr(first, "_store_checkpoint", _capture_interrupted)
    caught: BaseException | None = None
    try:
        await first._stage_analyze(assets)
    except BaseException as exc:
        caught = exc

    assert caught is failure
    assert interrupted_snapshots
    interrupted = interrupted_snapshots[-1]
    processed = set(interrupted["state"]["analyze_complete_hashes"])

    resumed_assets = [asset.model_copy(deep=True) for asset in assets]
    resumed = Orchestrator(config)
    resumed._seed_urls = ["https://example.test"]
    _install_serial_analysis(resumed, resumed_assets, monkeypatch)

    async def _accept_checkpoint(*_args: Any, **_kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(resumed, "_store_checkpoint", _accept_checkpoint)
    findings = await resumed._stage_analyze(
        resumed_assets,
        existing_findings=interrupted["findings"],
        processed_hashes=processed,
    )
    endpoint_values = [
        finding.extracted_value
        for finding in findings
        if finding.category is Category.ENDPOINT
    ]

    assert set(endpoint_values) == {
        f"/api/replay-{index:03d}" for index in range(5)
    }
    assert len(endpoint_values) == 5
    assert len(processed) == 2
    assert len(interrupted["findings"]) == 2


@pytest.mark.asyncio
async def test_remote_parallel_fallback_failure_is_not_completed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "remote-parallel-failure"))
    orchestrator._seed_urls = ["https://example.test"]
    assets = _assets(2, prefix="parallel-failure")
    checkpoint_states: list[dict[str, Any]] = []

    async def _run_synthetic(
        _task: Any,
        work: list[tuple[AssetStageWorkItemV2, tuple[Any, ...]]],
        **kwargs: Any,
    ) -> tuple[AssetStageTerminalOutcomeV2, ...]:
        on_terminal = kwargs["on_terminal"]
        first_item, first_payload = work[0]
        first_asset = first_payload[1]
        first = _asset_stage_outcome(
            first_item,
            result=(
                first_payload[0],
                True,
                [],
                None,
                "test-parser",
                [
                    _finding(
                        first_asset.url,
                        first_asset.content_hash,
                        "/api/parallel-success",
                    )
                ],
                [],
                {},
                (),
            ),
        )
        second = _asset_stage_outcome(
            work[1][0],
            terminal_kind=AssetStageTerminalKindV2.TASK_FAILED,
        )
        await on_terminal(first)
        await on_terminal(second)
        return first, second

    async def _capture_checkpoint(
        _stage: Any,
        _seed_urls: list[str],
        *,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> None:
        checkpoint_states.append(copy.deepcopy(stage_state or {}))

    monkeypatch.setattr(orchestrator_module, "_parallel_workers", lambda: 2)
    monkeypatch.setattr(
        orchestrator_module,
        "run_isolated_asset_stage_work",
        _run_synthetic,
    )
    monkeypatch.setattr(
        orchestrator,
        "_store_checkpoint",
        _capture_checkpoint,
    )

    findings = await orchestrator._stage_analyze(assets)

    assert len(checkpoint_states) == 2
    assert checkpoint_states[-1]["analyze_complete_hashes"] == [
        assets[0].content_hash
    ]
    assert [finding.extracted_value for finding in findings] == [
        "/api/parallel-success"
    ]
    assert PipelineStage.NORMALIZE.value not in orchestrator._retry_barriers
    assert any(
        issue.code == "asset_analysis_failed"
        and issue.stage == PipelineStage.ANALYZE.value
        and not issue.retryable
        for issue in orchestrator._completeness_issues
    )
    final_outcomes = checkpoint_states[-1]["analyze_asset_stage_outcomes_v2"]
    assert sorted(item["terminal_kind"] for item in final_outcomes) == [
        "completed",
        "task_failed",
    ]
    assert all(item["retryable"] is False for item in final_outcomes)


@pytest.mark.asyncio
async def test_remote_parallel_analyze_checkpoints_incremental_soft_frontier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orchestrator = Orchestrator(_config(tmp_path, "remote-parallel-residual"))
    orchestrator._seed_urls = ["https://example.test"]
    assets = _assets(4, prefix="parallel")
    checkpoint_states: list[dict[str, Any]] = []

    async def _run_synthetic(
        _task: Any,
        work: list[tuple[AssetStageWorkItemV2, tuple[Any, ...]]],
        **kwargs: Any,
    ) -> tuple[AssetStageTerminalOutcomeV2, ...]:
        on_terminal = kwargs["on_terminal"]
        on_soft_deadline = kwargs["on_soft_deadline"]
        outcomes: list[AssetStageTerminalOutcomeV2] = []
        for item, payload in work:
            index = payload[0]
            asset = payload[1]
            outcome = _asset_stage_outcome(
                item,
                result=(
                    index,
                    True,
                    [],
                    None,
                    "test-parser",
                    [
                        _finding(
                            asset.url,
                            asset.content_hash,
                            f"/api/parallel-{index:03d}",
                        )
                    ],
                    [],
                    {},
                    (),
                ),
            )
            outcomes.append(outcome)
        await on_terminal(outcomes[0])
        await on_terminal(outcomes[1])
        await on_soft_deadline(work[2][0])
        await on_terminal(outcomes[2])
        await on_terminal(outcomes[3])
        return tuple(outcomes)

    async def _capture_checkpoint(
        _stage: Any,
        _seed_urls: list[str],
        *,
        stage_state: dict[str, Any] | None = None,
        **_kwargs: Any,
    ) -> bool:
        checkpoint_states.append(copy.deepcopy(stage_state or {}))
        return True

    monkeypatch.setattr(orchestrator_module, "_parallel_workers", lambda: 2)
    monkeypatch.setattr(
        orchestrator_module,
        "run_isolated_asset_stage_work",
        _run_synthetic,
    )
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _capture_checkpoint)

    findings = await orchestrator._stage_analyze(assets)

    assert len(findings) == 4
    assert len(checkpoint_states) == 4
    assert [
        len(state["analyze_complete_hashes"])
        for state in checkpoint_states
    ] == [1, 2, 2, 4]
    assert checkpoint_states[-1]["analyze_complete_hashes"] == sorted(
        asset.content_hash for asset in assets
    )
    soft_frontier = checkpoint_states[2]["analyze_asset_stage_soft_frontier_v2"]
    assert len(soft_frontier) == 1
    assert soft_frontier[0]["asset_ref"].startswith("asset-")
    assert len(checkpoint_states[-1]["analyze_asset_stage_outcomes_v2"]) == 4
