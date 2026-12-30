"""Offline functional checks for the opt-in per-asset local pipeline."""

import asyncio
import json

import httpx
import pytest

import bundleInspector.cli as cli
import bundleInspector.core.local_asset_execution as execution
from bundleInspector.config import Config
from bundleInspector.core.asset_executor import WorkerFailure
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import JSAsset, PipelineCheckpoint
from tests.fixtures.report_rows import comparable_metadata


def _config(tmp_path, name, workers=1, isolated=True):
    return Config(
        cache_dir=tmp_path / "cache",
        job_id=name,
        performance={
            "execution": "isolated" if isolated else "legacy",
            "workers": workers,
            "worker_start_timeout_s": 30.0,
        },
    )


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths],
        recursive=False,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )


def _finding_signature(report):
    return sorted(
        [
            (
                finding.rule_id,
                finding.extracted_value,
                finding.evidence.model_dump(mode="json"),
                comparable_metadata(finding, report.findings),
                finding.severity.value,
                finding.confidence.value,
            )
            for finding in report.findings
        ],
        key=lambda item: json.dumps(item, sort_keys=True, default=str),
    )


def _asset_signature(report):
    return [asset.model_dump(mode="json", exclude={"fetch_time"}) for asset in report.assets]


def _differences(left, right, path=""):
    if isinstance(left, dict) and isinstance(right, dict):
        return [
            difference
            for key in left.keys() | right.keys()
            for difference in _differences(left.get(key), right.get(key), f"{path}.{key}")
        ]
    if (
        isinstance(left, (list, tuple))
        and isinstance(right, (list, tuple))
        and len(left) == len(right)
    ):
        return [
            difference
            for index, (a, b) in enumerate(zip(left, right, strict=True))
            for difference in _differences(a, b, f"{path}[{index}]")
        ]
    return [] if left == right else [(path, left, right)]


@pytest.mark.asyncio
@pytest.mark.parametrize("workers", [1, 2, 4])
async def test_native_local_parity_no_parent_parse_or_network(tmp_path, monkeypatch, workers):
    first, second = tmp_path / "one.js", tmp_path / "two.ts"
    first.write_text('fetch("/first-local");', encoding="utf-8")
    second.write_text('const label: string = "sample"; fetch("/second-local");', encoding="utf-8")
    baseline = await _run([first, second], _config(tmp_path, "legacy", isolated=False))

    def forbidden(*_args, **_kwargs):
        raise AssertionError("parent analysis or network must not run")

    monkeypatch.setattr(cli, "_build_analyzer", forbidden)
    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr("bundleInspector.parser.js_parser.JSParser.from_parser_config", forbidden)
    monkeypatch.setattr("bundleInspector.parser.ir_builder.IRBuilder.from_parser_config", forbidden)
    config = _config(tmp_path, f"isolated-{workers}", workers)
    candidate = await _run([first, second], config)
    assert candidate.findings and _finding_signature(candidate) == _finding_signature(baseline)
    assert _differences(_asset_signature(candidate), _asset_signature(baseline)) == []
    assert candidate.completeness == baseline.completeness
    store = ArtifactStore(config.cache_dir / config.job_id / "artifacts")
    for asset in candidate.assets:
        assert await store.get_ast(asset.content_hash, asset.ast_hash)
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert set(snapshot.stage_state[execution._GROUPS_KEY]) == {
        asset.id for asset in candidate.assets
    }


@pytest.mark.asyncio
async def test_source_map_virtual_sources_keep_coordinates_and_network_zero(tmp_path, monkeypatch):
    source = tmp_path / "bundle.js"
    source.write_text('fetch("/generated");\n//# sourceMappingURL=bundle.js.map', encoding="utf-8")
    (tmp_path / "bundle.js.map").write_text(
        json.dumps(
            {
                "version": 3,
                "file": "bundle.js",
                "sources": ["src/original.ts"],
                "sourcesContent": ['fetch("/original-only");'],
                "names": [],
                "mappings": "AAAA",
            }
        ),
        encoding="utf-8",
    )

    def no_network(*_args, **_kwargs):
        raise AssertionError("local network call")

    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    baseline = await _run([source], _config(tmp_path, "map-legacy", isolated=False))
    candidate = await _run([source], _config(tmp_path, "map-isolated"))
    assert any(finding.metadata.get("virtual_source") for finding in candidate.findings)
    assert _finding_signature(candidate) == _finding_signature(baseline)
    assert candidate.completeness == baseline.completeness


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "settings,code",
    [
        ({"job_memory_mib": 1}, "asset_memory_admission_limit"),
        ({"spill_max_mib": 1}, "asset_spill_limit"),
    ],
)
async def test_resource_rejection_persists_partial_not_complete_empty(tmp_path, settings, code):
    source = tmp_path / "resource.js"
    source.write_text('fetch("/must-not-be-silently-lost");', encoding="utf-8")
    config = _config(tmp_path, "resource-rejected")
    for name, value in settings.items():
        setattr(config.performance, name, value)
    report = await _run([source], config)
    assert not report.findings
    assert not report.completeness.is_complete
    assert code in {issue.code for issue in report.completeness.issues}
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    assert not snapshot.stage_state["analyze_complete_assets"]
    assert code in {issue.code for issue in snapshot.completeness.issues}


@pytest.mark.asyncio
async def test_small_ipc_limit_preserves_local_analysis_parity(tmp_path, monkeypatch):
    source = tmp_path / "chunk.js"
    source.write_text(
        'const label = "' + "z" * 20000 + '"; fetch("/chunk-fixture");', encoding="utf-8"
    )
    baseline = await _run([source], _config(tmp_path, "chunk-legacy", isolated=False))
    config = _config(tmp_path, "chunk-isolated")
    config.performance.ipc_message_kib = 32
    packed = []
    from bundleInspector.storage.worker_transport import Transport

    original = Transport.pack

    def observed(self, raw, owner, direction):
        result = original(self, raw, owner, direction)
        packed.append((direction, result.count))
        return result

    monkeypatch.setattr(Transport, "pack", observed)
    candidate = await _run([source], config)
    # The source stays in its encrypted artifact; only metadata crosses IPC.
    assert ("input", 0) in packed
    assert _finding_signature(candidate) == _finding_signature(baseline)
    assert candidate.completeness == baseline.completeness
    assert list((config.cache_dir / ".worker-transport").iterdir()) == []


@pytest.mark.asyncio
async def test_durable_completion_resumes_only_unfinished_asset(tmp_path, monkeypatch):
    paths = [tmp_path / f"asset-{index}.js" for index in range(3)]
    for index, path in enumerate(paths):
        path.write_text(f'fetch("/asset-{index}");', encoding="utf-8")
    config = _config(tmp_path, "resumed")
    original_write = FindingStore.store_checkpoint
    interruption = asyncio.CancelledError("after durable first asset")

    async def interrupt_after_write(store, checkpoint):
        await original_write(store, checkpoint)
        if checkpoint.stage_state.get(execution._GROUPS_KEY):
            raise interruption

    monkeypatch.setattr(FindingStore, "store_checkpoint", interrupt_after_write)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    monkeypatch.setattr(FindingStore, "store_checkpoint", original_write)
    snapshot = await FindingStore(config.cache_dir / config.job_id).get_checkpoint()
    completed = snapshot.stage_state["analyze_complete_assets"]
    assert len(completed) == 1
    observed_ids = []
    original_runner = execution.run_configured_asset_slots

    async def recording_runner(task, payloads, **kwargs):
        def recorded():
            for payload in payloads:
                observed_ids.append(payload[1].id)
                yield payload

        return await original_runner(task, recorded(), **kwargs)

    monkeypatch.setattr(execution, "run_configured_asset_slots", recording_runner)
    config.resume = True
    resumed = await _run(paths, config)
    assert len(observed_ids) == 2
    assert not set(completed).intersection(observed_ids)
    fresh = await _run(paths, _config(tmp_path, "fresh"))
    assert _differences(_finding_signature(resumed), _finding_signature(fresh)) == []
    assert resumed.completeness == fresh.completeness

    async def no_execution(*_args, **_kwargs):
        raise AssertionError("stored report reuse must not run workers")

    monkeypatch.setattr(execution, "run_configured_asset_slots", no_execution)
    reused = await _run(paths, config)
    assert reused.id == resumed.id


@pytest.mark.parametrize(
    "counts,completed",
    [
        ({"unknown": 0}, []),
        ({"asset": True}, ["asset"]),
        ({"asset": -1}, ["asset"]),
        ({"asset": 1}, ["asset"]),
        ({"asset": 0}, ["asset", "asset"]),
        ({}, ["asset"]),
    ],
)
def test_resume_group_binding_rejects_invalid_counts(counts, completed):
    asset = JSAsset(id="asset", url="file:///fixture.js", content=b"", content_hash="a" * 64)
    checkpoint = PipelineCheckpoint(
        job_id="job",
        stage="normalize",
        stage_state={
            execution._GROUPS_KEY: counts,
            "analyze_complete_assets": completed,
            execution._ORDER_KEY: ["asset"],
        },
    )
    with pytest.raises(WorkerFailure, match="checkpoint_groups_invalid"):
        execution._restore_groups([asset], checkpoint)
