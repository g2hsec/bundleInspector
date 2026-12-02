"""FIX-R4T R4-01: source maps never push a checkpoint over its limit, and a checkpoint that cannot be
stored never ends a scan.

Legacy execution checkpointed every parsed map inline (its raw text and every original source), so
about 32 MB of maps that are each within the product's map limit made the checkpoint exceed its
64 MiB envelope and the scan end without a report. Legacy checkpoints now carry the authenticated
artifact reference isolated execution uses, and a checkpoint that still cannot be stored is a
disclosed resumability loss.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from bundleInspector.core.completeness_semantics import ANALYSIS_NOTE, coverage_class
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.progress import PipelineStage
from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.storage import finding_store as finding_store_module
from bundleInspector.storage.atomic import AtomicCommitError
from bundleInspector.storage.finding_store import CheckpointSizeLimitError
from bundleInspector.storage.models import JSAsset, JSReference, PipelineCheckpoint, Report
from tests.test_core.test_wpg_sourcemap_discovery import ORIGIN, _asset, _config, _Network

_MIB = 1024 * 1024


def _big_map(index: int, size: int) -> str:
    """R4's shape: one original source of `size` bytes of padding comments (nothing to find)."""
    line = f"// padding line for a large original source, nothing to find here {index}\n"
    source = (line * (size // len(line) + 1))[:size]
    return json.dumps({
        "version": 3, "file": f"s{index}.js", "sources": [f"webpack://app/src/mod{index}.js"],
        "sourcesContent": [source], "names": [], "mappings": "AAAA",
    })


def _bigmap_site(monkeypatch, count: int, size: int, *, directive: bool) -> list[JSAsset]:
    responses = {}
    assets = []
    for index in range(count):
        body = f"fetch('/api/v1/s{index}');\n" + (f"//# sourceMappingURL=s{index}.js.map\n" if directive else "")
        responses[f"{ORIGIN}/bigmap/s{index}.js.map"] = httpx.Response(200, text=_big_map(index, size))
        assets.append(_asset(f"/bigmap/s{index}.js", body=body))
    _Network(monkeypatch, responses)
    return assets


async def _normalized(tmp_path: Path, name: str, assets: list[JSAsset], **config: Any) -> Orchestrator:
    owner = Orchestrator(_config(tmp_path, name, **config))
    for asset in assets:
        assert await owner._persist_asset(asset)
    owner._assets = list(assets)
    await owner._stage_normalize(assets)
    return owner


async def _durable_checkpoint(owner: Orchestrator) -> PipelineCheckpoint:
    assert owner._finding_store is not None
    checkpoint = await owner._finding_store.get_checkpoint()
    assert checkpoint is not None
    return checkpoint


def _issue_codes(owner: Orchestrator) -> list[str]:
    return sorted(issue.code for issue in owner._completeness_issues)


@pytest.mark.parametrize(
    ("count", "size", "directive"),
    [(4, 9 * _MIB, False), (8, 9 * _MIB // 2, True)],
    ids=["4x9MiB-probed", "8x4.5MiB-directive"],
)
async def test_r4_shapes_keep_source_maps_out_of_the_checkpoint(
    tmp_path, monkeypatch, count: int, size: int, directive: bool,
) -> None:
    assets = _bigmap_site(monkeypatch, count, size, directive=directive)

    owner = await _normalized(tmp_path, f"r4t-bigmap-{count}", assets)

    checkpoint = await _durable_checkpoint(owner)
    assert set(checkpoint.sourcemaps) == {asset.content_hash for asset in assets}
    assert all("bundleinspector_snapshot" in data for data in checkpoint.sourcemaps.values())
    assert owner._finding_store is not None
    assert owner._finding_store._checkpoint_path.stat().st_size < 4 * _MIB
    assert "checkpoint_persistence_failed" not in _issue_codes(owner)
    for asset in assets:
        parsed = owner._sourcemaps[asset.content_hash]
        sources = SourceMapResolver().get_original_sources(parsed)
        assert len(next(iter(sources.values()))) == size


async def test_legacy_resume_restores_the_identical_parsed_maps(tmp_path, monkeypatch) -> None:
    assets = _bigmap_site(monkeypatch, 3, 256 * 1024, directive=True)
    owner = await _normalized(tmp_path, "r4t-resume", assets)
    expected = {key: value.to_dict() for key, value in owner._sourcemaps.items()}
    checkpoint = await _durable_checkpoint(owner)

    resumed = Orchestrator(_config(tmp_path, "r4t-resume").model_copy(update={"resume": True}))
    restored_assets = await resumed._restore_assets(
        list(checkpoint.asset_hashes), sourcemaps=checkpoint.sourcemaps,
    )
    await resumed._restore_checkpoint_mappings(checkpoint)

    assert sorted(asset.content_hash for asset in restored_assets) == sorted(expected)
    assert resumed._resume_missing_normalized_hashes == set()
    assert {key: value.to_dict() for key, value in resumed._sourcemaps.items()} == expected
    assert _issue_codes(resumed) == []
    # The next checkpoint reuses the stored artifacts instead of writing the maps again.
    assert resumed._finding_store is not None and resumed._artifact_store is not None
    stored: list[str] = []
    original = resumed._artifact_store.store_sourcemap

    async def _recording(content: bytes, js_hash: str) -> str:
        stored.append(js_hash)
        return await original(content, js_hash)

    monkeypatch.setattr(resumed._artifact_store, "store_sourcemap", _recording)
    await resumed._store_checkpoint(PipelineStage.NORMALIZE, [ORIGIN], assets=restored_assets)
    assert stored == []
    assert (await _durable_checkpoint(resumed)).sourcemaps == checkpoint.sourcemaps


async def test_legacy_restore_never_leaves_a_reference_for_legacy_analysis(tmp_path, monkeypatch) -> None:
    assets = _bigmap_site(monkeypatch, 2, 32 * 1024, directive=True)
    owner = await _normalized(tmp_path, "r4t-unrestored", assets)
    checkpoint = await _durable_checkpoint(owner)

    resumed = Orchestrator(_config(tmp_path, "r4t-unrestored").model_copy(update={"resume": True}))
    restored = await resumed._restore_assets([assets[1].content_hash], sourcemaps=checkpoint.sourcemaps)
    await resumed._restore_checkpoint_mappings(checkpoint)

    # Only the restored asset's map can be loaded (a reference is bound to its asset).
    assert [asset.content_hash for asset in restored] == [assets[1].content_hash]
    assert set(resumed._sourcemaps) == {assets[1].content_hash}
    assert type(resumed._sourcemaps[assets[1].content_hash]).__name__ == "SourceMapInfo"


async def test_legacy_resume_replays_normalization_when_a_map_artifact_is_gone(tmp_path, monkeypatch) -> None:
    assets = _bigmap_site(monkeypatch, 2, 64 * 1024, directive=True)
    owner = await _normalized(tmp_path, "r4t-gone", assets)
    checkpoint = await _durable_checkpoint(owner)
    victim = assets[0]
    reference = SourceMapSnapshotReference.from_dict(checkpoint.sourcemaps[victim.content_hash])
    assert owner._artifact_store is not None
    artifact = owner._artifact_store._sourcemap_path / f"{victim.content_hash}_{reference.map_digest[:16]}.map"
    assert artifact.is_file()
    artifact.unlink()

    resumed = Orchestrator(_config(tmp_path, "r4t-gone").model_copy(update={"resume": True}))
    await resumed._restore_assets(list(checkpoint.asset_hashes), sourcemaps=checkpoint.sourcemaps)
    await resumed._restore_checkpoint_mappings(checkpoint)

    # The asset's normalization is replayed (rebuilding its map); the intact one is restored.
    assert resumed._resume_missing_normalized_hashes == {victim.content_hash}
    assert victim.content_hash not in resumed._sourcemaps
    assert resumed._sourcemaps[assets[1].content_hash].to_dict() == owner._sourcemaps[assets[1].content_hash].to_dict()
    assert _issue_codes(resumed) == []


async def test_a_checkpoint_over_its_limit_is_a_disclosed_resumability_loss(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "r4t-limit"))
    assert owner._finding_store is not None
    baseline = PipelineCheckpoint(
        schema_version=2, job_id=owner.job_id, seed_urls=["https://example.test"],
        stage=PipelineStage.CRAWL.value,
    )
    path = await owner._finding_store.store_checkpoint(baseline)
    baseline_bytes = path.read_bytes()
    owner._checkpoint_snapshot = baseline
    monkeypatch.setattr(finding_store_module, "_MAX_CHECKPOINT_BYTES", len(baseline_bytes) + 512)

    refs = [JSReference(url=f"https://example.test/r{index}.js") for index in range(64)]
    await owner._store_checkpoint(
        PipelineStage.CRAWL,
        ["https://example.test"],
        js_refs=refs,
        stage_state={"crawl_complete_seeds": ["https://example.test"]},
    )

    # The stored checkpoint is untouched and stays the resume point.
    assert path.read_bytes() == baseline_bytes
    (issue,) = [issue for issue in owner._completeness_issues if issue.code == "checkpoint_persistence_failed"]
    assert (issue.stage, issue.retryable, issue.affected_count) == ("crawl", False, 1)
    assert issue.details["reason"] == "size_limit"
    assert issue.details["max_bytes"] == len(baseline_bytes) + 512
    assert issue.details["envelope_bytes"] > len(baseline_bytes) + 512
    assert coverage_class(issue) == ANALYSIS_NOTE

    # The next checkpoint that fits carries everything the unstored one held (refs, stage state).
    monkeypatch.setattr(finding_store_module, "_MAX_CHECKPOINT_BYTES", 64 * _MIB)
    await owner._store_checkpoint(PipelineStage.DOWNLOAD, ["https://example.test"], assets=[])
    stored = await _durable_checkpoint(owner)
    assert stored.stage == PipelineStage.DOWNLOAD.value
    assert [ref.url for ref in stored.js_refs] == [ref.url for ref in refs]
    assert stored.stage_state["crawl_complete_seeds"] == ["https://example.test"]
    assert [item.code for item in stored.completeness.issues] == ["checkpoint_persistence_failed"]


async def test_store_integrity_failures_still_end_the_scan(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "r4t-integrity"))
    assert owner._finding_store is not None
    failure = AtomicCommitError(
        owner._finding_store._checkpoint_path, operation="replace", cause=OSError("synthetic"),
    )

    async def _fail(_checkpoint: PipelineCheckpoint) -> Path:
        raise failure

    monkeypatch.setattr(owner._finding_store, "store_checkpoint", _fail)
    with pytest.raises(AtomicCommitError):
        await owner._store_checkpoint(PipelineStage.CRAWL, ["https://example.test"])


async def test_an_unstored_terminal_checkpoint_is_disclosed_in_the_report(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "r4t-terminal"))
    assert owner._finding_store is not None
    store = owner._finding_store
    original = store.store_checkpoint

    async def _crawl(*_args: Any, **_kwargs: Any) -> list[Any]:
        return []

    async def _terminal_fails(checkpoint: PipelineCheckpoint) -> Path:
        if checkpoint.terminal_analysis_snapshot is not None:
            raise CheckpointSizeLimitError(envelope_bytes=67_108_865, max_bytes=67_108_864)
        return await original(checkpoint)

    monkeypatch.setattr(owner, "_stage_crawl", _crawl)
    monkeypatch.setattr(store, "store_checkpoint", _terminal_fails)

    report = await owner.run(["https://example.test"])

    assert isinstance(report, Report)
    (issue,) = [item for item in report.completeness.issues if item.code == "checkpoint_persistence_failed"]
    assert issue.message in report.warnings
    durable = await store.get_checkpoint()
    assert durable is not None and durable.terminal_analysis_snapshot is None
    # Not published without its terminal checkpoint: presentation-only, nothing stored.
    assert "report_persistence_failed" in {item.code for item in report.completeness.issues}
    assert not list((tmp_path / "cache" / owner.job_id / "reports").glob("*.json"))


async def test_a_scan_whose_checkpoints_cannot_be_stored_still_reports(tmp_path, monkeypatch) -> None:
    owner = Orchestrator(_config(tmp_path, "r4t-run"))
    assert owner._finding_store is not None
    failure = CheckpointSizeLimitError(envelope_bytes=67_108_865, max_bytes=67_108_864)

    async def _crawl(*_args: Any, **_kwargs: Any) -> list[Any]:
        return []

    async def _fail(_checkpoint: PipelineCheckpoint) -> Path:
        raise failure

    monkeypatch.setattr(owner, "_stage_crawl", _crawl)
    monkeypatch.setattr(owner._finding_store, "store_checkpoint", _fail)

    report = await owner.run(["https://example.test"])

    assert isinstance(report, Report)
    codes = [issue.code for issue in report.completeness.issues]
    assert "checkpoint_persistence_failed" in codes
