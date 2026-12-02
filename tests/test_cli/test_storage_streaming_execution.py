"""Offline native local/remote persistence and resume-repair selection."""

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core.orchestrator import BundleInspector, Orchestrator
from bundleInspector.core.resume_policy import (
    build_local_resume_signature,
    build_remote_resume_signature,
    embed_report_resume_signature,
)
from bundleInspector.storage import finding_store as storage
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Report


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def no_network(*_args, **_kwargs):
        pytest.fail("persistence wiring tests must not contact a network")

    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)


def _config(tmp_path, execution):
    return Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp", job_id="stream-job",
        crawler={"use_headless": False}, performance={
            "execution": execution, "report_package_enabled": True, "report_package_quota_mib": 2,
        },
    )


def _observe(monkeypatch):
    stored = []
    projected = []
    original_store = FindingStore.store_report
    original_project = storage.project_report_records

    async def store(self, report):
        stored.append(self.stream_reports)
        assert self.report_package_max_bytes == (2 * 1024 * 1024 if self.stream_reports else None)
        return await original_store(self, report)

    def project(*args, **kwargs):
        projected.append(True)
        return original_project(*args, **kwargs)

    monkeypatch.setattr(FindingStore, "store_report", store)
    monkeypatch.setattr(storage, "project_report_records", project)
    return stored, projected


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
async def test_native_local_store_selects_only_isolated_streaming(tmp_path, monkeypatch, execution):
    config = _config(tmp_path, execution)
    source = tmp_path / "fixture.js"
    source.write_text('const fixture = "local-body-preserved";', encoding="utf-8")
    stored, projected = _observe(monkeypatch)
    report = await cli._run_local_analysis(
        [str(source)], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )
    assert stored and all(flag is (execution == "isolated") for flag in stored)
    assert bool(projected) is (execution == "isolated")
    assert len(report.assets) == 1
    assert b"local-body-preserved" in report.assets[0].content
    restored = await FindingStore(config.cache_dir / config.job_id).get_report(report.id)
    assert restored is not None
    assert restored.assets[0].content == b""


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
async def test_remote_owner_store_selects_only_isolated_streaming(tmp_path, monkeypatch, execution):
    config = _config(tmp_path, execution)
    owner = Orchestrator(config)
    assert owner._finding_store.stream_reports is (execution == "isolated")
    stored, projected = _observe(monkeypatch)
    report = Report(id="remote-report", job_id=config.job_id)
    assert await owner._persist_report(report)
    assert stored == [execution == "isolated"]
    assert bool(projected) is (execution == "isolated")
    assert await FindingStore(config.cache_dir / config.job_id).get_report(report.id) is not None


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("mode", ["local", "remote"])
async def test_resume_repair_uses_execution_profile_and_clean_resume_does_not_rewrite(
    tmp_path, monkeypatch, execution, mode,
):
    config = _config(tmp_path, execution)
    config.resume = True
    source = tmp_path / "fixture.js"
    source.write_text('const fixture = "resume";', encoding="utf-8")
    inputs = [str(source)] if mode == "local" else ["https://example.test"]
    signature = (
        build_local_resume_signature(config, recursive=False, include_json=False, input_paths=inputs)
        if mode == "local" else build_remote_resume_signature(config)
    )
    repository = JobRepository(config.cache_dir)
    repository.register_owner(config.job_id, "local")
    report = Report(id="repair-report", job_id=config.job_id, seed_urls=inputs,
                    config=embed_report_resume_signature({}, signature))
    await FindingStore(config.cache_dir / config.job_id).store_report(report)
    stored, projected = _observe(monkeypatch)

    async def resume():
        if mode == "remote":
            return await BundleInspector(config)._try_resume_report(inputs)
        return await cli._try_resume_local_report(
            config.cache_dir, config.job_id, paths=inputs, config=config,
            recursive=False, include_json=False,
        )

    repaired = await resume()
    assert repaired is not None and repaired.id == report.id
    assert cli.is_canonical_report(repaired)
    assert stored == [execution == "isolated"]
    assert bool(projected) is (execution == "isolated")
    stored.clear()
    projected.clear()
    clean = await resume()
    assert clean is not None and clean.id == report.id
    assert stored == projected == []
