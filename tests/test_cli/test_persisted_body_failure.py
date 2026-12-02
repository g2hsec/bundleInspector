"""Native offline local failure/retry; assertions are not RSS measurements."""

import asyncio
import hashlib

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.core import local_asset_execution as execution
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import CompletenessIssue
from bundleInspector.storage.persisted_body_fallback import PersistedBodyFallback
from tests.test_cli.test_local_sourcemap_lifetime import _config, _fixture, _run, _signature


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("fixture must not access network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)


@pytest.mark.parametrize("isolated", [False, True])
@pytest.mark.parametrize("beautify", [False, True])
@pytest.mark.parametrize("phase", ["source", "map", "metadata"])
async def test_local_failed_component_releases_only_persisted_bodies_and_replays(
    tmp_path, monkeypatch, isolated, beautify, phase,
):
    path, raw_map = _fixture(tmp_path)
    baseline_config = _config(tmp_path, "baseline", isolated=False)
    baseline_config.parser.beautify = beautify
    baseline = await _run([path], baseline_config)
    config = _config(tmp_path, "candidate", isolated=isolated)
    config.parser.beautify = beautify
    original_runner = execution.run_local_isolated_analysis
    method = {"source": "store_js", "map": "store_sourcemap", "metadata": "store_asset_meta"}[phase]
    inspected = []

    async def fail(*_args):
        raise OSError("fixture component unavailable")

    async def inspect(assets, **kwargs):
        assert len(assets) == 1
        asset = assets[0]
        if phase == "source":
            assert not kwargs["source_references"]
            assert asset.content
        else:
            assert asset.content == b""
            reference = kwargs["source_references"][asset.id]
            assert reference.source_hash == (asset.normalized_hash or asset.content_hash)
        # The existing pre-normalization map path can independently persist the
        # map even when JS writes fail, so only a map-write fault retains it here.
        assert asset.sourcemap_content == (raw_map if phase == "map" else None)
        inspected.append(asset.id)
        return await original_runner(assets, **kwargs)

    original_meta = ArtifactStore.store_asset_meta

    async def metadata(store, asset):
        assert asset.content
        assert hashlib.sha256(asset.content).hexdigest() == (
            asset.normalized_hash or asset.content_hash
        )
        return await original_meta(store, asset)

    async def exercise(run_config, *, previous_lifetime=False):
        with monkeypatch.context() as faults:
            faults.setattr(ArtifactStore, "store_asset_meta", metadata)
            faults.setattr(ArtifactStore, method, fail)
            if previous_lifetime:
                # Independently replay the previous retention policy with the
                # same execution mode, native workers and persistence faults.
                faults.setattr(PersistedBodyFallback, "release", lambda *_args: None)
            else:
                faults.setattr(execution, "run_local_isolated_analysis", inspect)
            failed_report = await _run([path], run_config)
        store = FindingStore(run_config.cache_dir / run_config.job_id)
        failed_checkpoint = await store.get_checkpoint()
        run_config.resume = True
        resumed_report = await _run([path], run_config)
        return failed_report, failed_checkpoint, resumed_report, await store.get_checkpoint()

    control_config = _config(tmp_path, "control", isolated=isolated)
    control_config.parser.beautify = beautify
    control, previous, previous_resume, previous_commit = await exercise(
        control_config, previous_lifetime=True,
    )
    report, checkpoint, resumed, committed = await exercise(config)

    def state(snapshot):
        # Only collection timestamps vary across independent native runs.
        return {**snapshot.stage_state, "local_asset_metadata": [
            {key: value for key, value in asset.items() if key != "fetch_time"}
            for asset in snapshot.stage_state["local_asset_metadata"]
        ]}

    assert len(inspected) == int(isolated)
    assert _signature(report) == _signature(control) == _signature(baseline)
    assert not report.completeness.is_complete
    assert report.completeness == control.completeness
    assert "asset_persistence_failed" in {issue.code for issue in report.completeness.issues}
    assert report.assets[0].content == baseline.assets[0].content
    assert report.assets[0].sourcemap_content == raw_map
    assert checkpoint.stage == "collect"
    assert checkpoint.stage_state["collect_complete_assets"] == []
    assert checkpoint.stage_state["normalize_complete_assets"] == []
    # Legacy completion markers historically include analyzed (not persisted)
    # assets, but the collect barrier still prevents a completed-stage resume.
    assert checkpoint.stage_state["analyze_complete_assets"] == (
        [] if isolated else [report.assets[0].id]
    )
    assert state(checkpoint) == state(previous)
    # A cached body is insufficient by itself: the resumed run repairs durable
    # metadata before retiring the historical persistence issue.
    assert resumed.completeness == previous_resume.completeness
    assert resumed.completeness.is_complete
    assert _signature(resumed) == _signature(previous_resume) == _signature(baseline)
    assert resumed.assets[0].content == baseline.assets[0].content
    assert resumed.assets[0].sourcemap_content == raw_map
    assert committed.stage == "analyze"
    assert state(committed) == state(previous_commit)
    assert committed.stage_state["analyze_complete_assets"] == [resumed.assets[0].id]


@pytest.mark.parametrize("recovered", [False, True])
async def test_resume_repairs_only_successfully_retried_persistence(tmp_path, monkeypatch, recovered):
    source = tmp_path / "plain.js"
    source.write_text("const stable = 1;", encoding="utf-8")
    config = _config(tmp_path, "repair", isolated=False)
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    original = ArtifactStore.store_asset_meta

    async def fail(*_args):
        raise OSError("metadata unavailable")

    monkeypatch.setattr(ArtifactStore, "store_asset_meta", fail)
    await _run([source], config)
    store = FindingStore(config.cache_dir / config.job_id)
    checkpoint = await store.get_checkpoint()
    unrelated = CompletenessIssue(
        code="local_read_failed", stage="collect", message="Another input was unreadable",
        retryable=True, affected_count=2,
    )
    # New upstream work invalidates the captured terminal report inputs.
    checkpoint = checkpoint.model_copy(update={"terminal_analysis_snapshot": None}, deep=True)
    checkpoint.completeness.issues.append(unrelated)
    await store.store_checkpoint(checkpoint)

    if recovered:
        monkeypatch.setattr(ArtifactStore, "store_asset_meta", original)
    config.resume = True
    resumed = await _run([source], config)
    committed = await store.get_checkpoint()
    assert unrelated in resumed.completeness.issues
    assert unrelated in committed.completeness.issues
    failures = [issue for issue in resumed.completeness.issues
                if issue.code == "asset_persistence_failed"]
    assert bool(failures) is not recovered
    assert committed.stage == ("analyze" if recovered else "collect")
    assert committed.stage_state["collect_complete_assets"] == (
        [resumed.assets[0].id] if recovered else []
    )
    assert all(issue.affected_count == 1 for issue in failures)


@pytest.mark.parametrize("kind", ["cancel", "interrupt", "unsafe", "committed", "memory"])
async def test_local_fatal_or_memory_error_does_not_use_new_fallback(tmp_path, monkeypatch, kind):
    source = tmp_path / "plain.js"
    body = b"const stable = 1;"
    source.write_bytes(body)
    config = _config(tmp_path, "exception")
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    error = {
        "cancel": asyncio.CancelledError("fixture"),
        "interrupt": KeyboardInterrupt("fixture"),
        "unsafe": UnsafePathError("fixture"),
        "committed": AtomicCommitError(source, operation="replace", cause=OSError("fixture")),
        "memory": MemoryError("fixture"),
    }[kind]
    captured = []
    original_record = cli.record_local_asset

    def record(asset, status):
        if status == "admitted":
            captured.append(asset)
        original_record(asset, status)

    def no_fallback(*_args):
        raise AssertionError("this exception must not use the new body fallback")

    async def fail(*_args):
        raise error

    monkeypatch.setattr(cli, "record_local_asset", record)
    monkeypatch.setattr(PersistedBodyFallback, "release", no_fallback)
    monkeypatch.setattr(ArtifactStore, "store_asset_meta", fail)
    if kind == "memory":
        # Existing local metadata MemoryError is recorded as partial, unlike the
        # remote fatal path; this memory-lifetime change does not redefine it.
        report = await _run([source], config)
        assert not report.completeness.is_complete
        assert report.assets[0].content == body
    else:
        with pytest.raises(type(error)) as caught:
            await _run([source], config)
        assert caught.value is error
    assert len(captured) == 1 and captured[0].content == body
