"""Native local collection/publication terminals remain independent of analysis."""

from __future__ import annotations

import asyncio
import json

import pytest

import bundleInspector.cli as cli_module
from bundleInspector.core import performance_cli
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from tests.fixtures.runtime_traits import originally_raised


@pytest.fixture
def local_case(tmp_path):
    source = tmp_path / "native-terminal.js"
    source.write_text("const PRIVATE_TERMINAL_SOURCE_CANARY = 1;", encoding="utf-8")
    config = cli_module.Config()
    config.cache_dir = tmp_path / "cache"
    config.temp_dir = tmp_path / "temp"
    return source, config


def _receipt(tmp_path, name):
    text = (tmp_path / f"{name}.performance.json").read_text(encoding="utf-8")
    assert "PRIVATE_TERMINAL_SOURCE_CANARY" not in text
    assert "PRIVATE_NATIVE_TERMINAL_ERROR" not in text
    assert str(tmp_path) not in text
    result = json.loads(text)
    assert result["active_span_count"] == 0
    assert "conflicting_terminal" not in result["invalid_reasons"]
    return result


def _invoke(tmp_path, config, paths, name="run"):
    @performance_cli.performance_receipt_options
    def command():
        report = asyncio.run(
            cli_module._run_local_analysis(
                paths=[str(path) for path in paths],
                recursive=False,
                include_json=False,
                verbose=False,
                quiet=True,
                config=config,
            )
        )
        performance_cli.record_analysis_terminal(report)
        return report

    report = command(performance_receipt=tmp_path / f"{name}.performance.json")
    return report, _receipt(tmp_path, name)


def test_native_degraded_collection_is_not_hidden_by_successful_publication(tmp_path, local_case):
    source, config = local_case
    source.write_text(
        "const PRIVATE_TERMINAL_SOURCE_CANARY = 1;\n//# sourceMappingURL=missing.js.map\n",
        encoding="utf-8",
    )
    config.parser.resolve_sourcemaps = True
    report, receipt = _invoke(tmp_path, config, [source])
    assert report.completeness.status.value == "partial"
    assert any(issue.code == "local_sourcemap_missing" for issue in report.completeness.issues)
    assert receipt["terminal"] == {
        "collection": "partial",
        "analysis": "partial",
        "publication": "completed",
        "output": None,
    }


def test_empty_fresh_collection_does_not_invent_publication(tmp_path, local_case):
    _source, config = local_case
    empty = tmp_path / "empty"
    empty.mkdir()
    report, receipt = _invoke(tmp_path, config, [empty])
    assert report.summary.total_js_files == 0
    assert receipt["terminal"] == {
        "collection": "completed",
        "analysis": "completed",
        "publication": "not_started",
        "output": None,
    }


@pytest.mark.parametrize("cancelled", [False, True])
def test_native_collection_failure_preserves_its_exception_and_axis(
    tmp_path, local_case, monkeypatch, cancelled
):
    source, config = local_case
    error = (asyncio.CancelledError if cancelled else RuntimeError)("PRIVATE_NATIVE_TERMINAL_ERROR")

    async def fail_collection(self, paths):
        raise error
        yield  # An actual async generator, matching native collector ownership.

    monkeypatch.setattr(cli_module.LocalCollector, "collect", fail_collection)
    with pytest.raises(type(error)) as observed:
        _invoke(tmp_path, config, [source])
    assert originally_raised(observed.value) is error
    receipt = _receipt(tmp_path, "run")
    assert receipt["terminal"]["collection"] == ("cancelled" if cancelled else "failed")
    assert receipt["terminal"]["publication"] is None


def test_consumer_storage_abort_is_partial_collection_not_native_collector_failure(
    tmp_path, local_case, monkeypatch
):
    source, config = local_case
    error = cli_module.UnsafePathError("PRIVATE_NATIVE_TERMINAL_ERROR")

    async def fail_store(*args, **kwargs):
        raise error

    monkeypatch.setattr(ArtifactStore, "store_asset_meta", fail_store)
    with pytest.raises(type(error)) as observed:
        _invoke(tmp_path, config, [source])
    assert originally_raised(observed.value) is error
    receipt = _receipt(tmp_path, "run")
    assert receipt["terminal"]["collection"] == "partial"
    assert receipt["terminal"]["analysis"] == "failed"
    assert receipt["phases"]["collect"]["failed"] == 0
    assert receipt["work"]["asset"]["not_started"]["count"] == 1


def test_recoverable_storage_issue_does_not_change_exhausted_collection_terminal(
    tmp_path, local_case, monkeypatch
):
    source, config = local_case
    original = ArtifactStore.store_asset_meta
    calls = 0

    async def first_store_fails(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("PRIVATE_NATIVE_TERMINAL_ERROR")
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(ArtifactStore, "store_asset_meta", first_store_fails)
    report, receipt = _invoke(tmp_path, config, [source])
    assert report.completeness.status.value == "partial"
    assert receipt["terminal"]["collection"] == "completed"
    assert receipt["terminal"]["publication"] == "completed"


@pytest.mark.parametrize("failure_kind", ["generic", "strict", "cancelled"])
def test_native_report_store_failure_preserves_prepublication_analysis(
    tmp_path, local_case, monkeypatch, failure_kind
):
    source, config = local_case
    error_type = {
        "generic": RuntimeError,
        "strict": cli_module.UnsafePathError,
        "cancelled": asyncio.CancelledError,
    }[failure_kind]
    error = error_type("PRIVATE_NATIVE_TERMINAL_ERROR")

    async def fail_report_store(*args, **kwargs):
        raise error

    monkeypatch.setattr(FindingStore, "store_report", fail_report_store)
    if failure_kind == "generic":
        report, _ = _invoke(tmp_path, config, [source])
        assert not cli_module.is_canonical_report(report)
    else:
        with pytest.raises(error_type) as observed:
            _invoke(tmp_path, config, [source])
        assert originally_raised(observed.value) is error
    receipt = _receipt(tmp_path, "run")
    assert receipt["terminal"]["collection"] == "completed"
    assert receipt["terminal"]["analysis"] == "completed"
    assert receipt["terminal"]["publication"] == (
        "cancelled" if failure_kind == "cancelled" else "failed"
    )


def test_report_preparation_failure_does_not_reclassify_analysis(tmp_path, local_case, monkeypatch):
    source, config = local_case
    error = RuntimeError("PRIVATE_NATIVE_TERMINAL_ERROR")

    def fail_finalize(*args, **kwargs):
        raise error

    monkeypatch.setattr(cli_module, "finalize_report", fail_finalize)
    with pytest.raises(RuntimeError) as observed:
        _invoke(tmp_path, config, [source])
    assert originally_raised(observed.value) is error
    receipt = _receipt(tmp_path, "run")
    assert receipt["terminal"]["analysis"] == "completed"
    assert receipt["terminal"]["publication"] == "failed"


def test_ownerless_private_store_is_not_canonical_publication(tmp_path, local_case):
    source, config = local_case
    config.job_id = "ownerless-terminal-job"
    FindingStore(config.cache_dir / config.job_id)
    report, receipt = _invoke(tmp_path, config, [source])
    assert not cli_module.is_canonical_report(report)
    assert receipt["terminal"]["collection"] == "completed"
    assert receipt["terminal"]["publication"] == "partial"
    assert not (config.cache_dir / config.job_id / ".owner").exists()


def test_clean_native_report_resume_does_not_claim_new_collection_or_publication(
    tmp_path, local_case, monkeypatch
):
    source, config = local_case
    original, _ = _invoke(tmp_path, config, [source], "initial")
    config.resume = True

    async def forbidden_store(*args, **kwargs):
        pytest.fail("clean report resume must not republish")

    async def forbidden_collection(*args, **kwargs):
        pytest.fail("clean report resume must not recollect")
        yield

    monkeypatch.setattr(FindingStore, "store_report", forbidden_store)
    monkeypatch.setattr(cli_module.LocalCollector, "collect", forbidden_collection)
    resumed, receipt = _invoke(tmp_path, config, [source], "resumed")
    assert resumed.id == original.id
    assert receipt["terminal"] == {
        "collection": "not_started",
        "analysis": "completed",
        "publication": "not_started",
        "output": None,
    }
    assert receipt["phases"]["collect"] is None


@pytest.mark.parametrize("store_fails", [False, True])
def test_native_resume_repair_observes_real_publication_without_recollection(
    tmp_path, local_case, monkeypatch, store_fails
):
    source, config = local_case
    original_report, _ = _invoke(tmp_path, config, [source], "initial")
    config.resume = True
    original_store = FindingStore.store_report
    writes = []

    async def observed_store(self, report):
        writes.append(report.id)
        if store_fails:
            raise RuntimeError("PRIVATE_NATIVE_TERMINAL_ERROR")
        return await original_store(self, report)

    monkeypatch.setattr(cli_module, "runtime_observation_marker", lambda report: None)
    monkeypatch.setattr(FindingStore, "store_report", observed_store)
    resumed, receipt = _invoke(tmp_path, config, [source], "resumed")
    assert resumed.id == original_report.id
    assert writes == [original_report.id]
    assert receipt["terminal"]["collection"] == "not_started"
    assert receipt["terminal"]["analysis"] == "completed"
    assert receipt["terminal"]["publication"] == ("failed" if store_fails else "completed")


def test_discarded_resume_candidate_does_not_hide_fresh_partial_analysis(
    tmp_path, local_case, monkeypatch
):
    source, config = local_case
    original_report, _ = _invoke(tmp_path, config, [source], "initial")
    config.resume = True
    native_marker = cli_module.mark_runtime_observation
    marks = 0

    def fail_only_resume_marker(*args, **kwargs):
        nonlocal marks
        marks += 1
        if marks == 1:
            raise RuntimeError("PRIVATE_NATIVE_TERMINAL_ERROR")
        return native_marker(*args, **kwargs)

    def fail_parse(*args, **kwargs):
        raise RuntimeError("PRIVATE_NATIVE_TERMINAL_ERROR")

    async def checkpoint_miss(*args, **kwargs):
        return None

    monkeypatch.setattr(cli_module, "runtime_observation_marker", lambda report: None)
    monkeypatch.setattr(cli_module, "mark_runtime_observation", fail_only_resume_marker)
    monkeypatch.setattr(JSParser, "parse", fail_parse)
    monkeypatch.setattr(FindingStore, "get_checkpoint", checkpoint_miss)
    fresh, receipt = _invoke(tmp_path, config, [source], "fallback")
    assert fresh.id != original_report.id
    assert marks == 2
    assert fresh.completeness.status.value == "partial"
    assert receipt["terminal"]["analysis"] == "partial"
    assert receipt["terminal"]["publication"] == "completed"
