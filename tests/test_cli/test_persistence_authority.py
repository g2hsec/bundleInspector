from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from bundleInspector.cli import _run_local_analysis, main
from bundleInspector.config import Config
from bundleInspector.core.orchestrator import BundleInspector, Orchestrator
from bundleInspector.core.report_context import dashboard_analysis_ref
from bundleInspector.core.report_finalizer import (
    REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
    REPORT_PERSISTENCE_FAILED_CODE,
    is_canonical_report,
)
from bundleInspector.core.resume_policy import (
    build_remote_resume_signature,
    embed_report_resume_signature,
)
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_REPORT_MARKER = '<script id="bundleInspector-report-data" type="application/json">'
_MODEL_MARKER = '<script id="bundleInspector-dashboard-model" type="application/json">'


def _island(html: str, marker: str) -> str:
    return html.split(marker, 1)[1].split("</script>", 1)[0]


def _embedded_issues(html: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    report_data = json.loads(_island(html, _REPORT_MARKER))
    model_data = json.loads(_island(html, _MODEL_MARKER))
    return report_data["completeness"]["issues"], model_data["coverage"]["issues"]


def _write_config(tmp_path: Path, *, cache_dir: Path, output_path: Path) -> Path:
    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "cache_dir": str(cache_dir),
                "output": {"format": "html", "output_file": str(output_path)},
            }
        ),
        encoding="utf-8",
    )
    return config_path


def test_local_cli_report_write_failure_keeps_presentation_without_join_refs(
    monkeypatch,
    tmp_path,
) -> None:
    source = tmp_path / "report-write-failure.js"
    source.write_text('fetch("/api/persistence");', encoding="utf-8")
    cache_dir = tmp_path / "cache"
    output_path = tmp_path / "report.html"
    config_path = _write_config(tmp_path, cache_dir=cache_dir, output_path=output_path)
    private_error = "PRIVATE_REPORT_WRITE_ERROR_CANARY"

    async def fail_report_write(self, report):
        raise OSError(private_error)

    monkeypatch.setattr(FindingStore, "store_report", fail_report_write)

    result = CliRunner().invoke(
        main,
        [
            "analyze",
            str(source),
            "--config",
            str(config_path),
            "--job-id",
            "report-write-failure",
            "--quiet",
        ],
    )

    assert result.exit_code == 0, result.output
    html = output_path.read_text(encoding="utf-8")
    embedded = _island(html, _REPORT_MARKER) + _island(html, _MODEL_MARKER)
    for issues in _embedded_issues(html):
        assert any(issue["code"] == REPORT_PERSISTENCE_FAILED_CODE for issue in issues)
    assert "dashboard-analysis-" not in embedded
    assert "dashboard-finding-" not in embedded
    assert private_error not in html
    reports_path = cache_dir / "report-write-failure" / "reports"
    assert not list(reports_path.glob("*.json"))


def test_local_cli_ownerless_storage_remains_private_and_nonretryable(tmp_path) -> None:
    source = tmp_path / "ownerless.js"
    source.write_text('fetch("/api/ownerless");', encoding="utf-8")
    cache_dir = tmp_path / "cache"
    job_id = "ownerless-local-analysis"
    FindingStore(cache_dir / job_id)
    output_path = tmp_path / "ownerless.html"
    config_path = _write_config(tmp_path, cache_dir=cache_dir, output_path=output_path)

    result = CliRunner().invoke(
        main,
        [
            "analyze",
            str(source),
            "--config",
            str(config_path),
            "--job-id",
            job_id,
            "--quiet",
        ],
    )

    assert result.exit_code == 0, result.output
    html = output_path.read_text(encoding="utf-8")
    embedded = _island(html, _REPORT_MARKER) + _island(html, _MODEL_MARKER)
    for issues in _embedded_issues(html):
        publication_issues = [
            issue
            for issue in issues
            if issue["code"] == REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE
        ]
        assert len(publication_issues) == 1
        assert publication_issues[0]["retryable"] is False
        assert all(issue["code"] != REPORT_PERSISTENCE_FAILED_CODE for issue in issues)
    assert "dashboard-analysis-" not in embedded
    assert "dashboard-finding-" not in embedded
    assert not (cache_dir / job_id / ".owner").exists()
    assert list((cache_dir / job_id / "reports").glob("*.json"))
    assert JobRepository(cache_dir).list_job_ids("local") == []


@pytest.mark.asyncio
async def test_local_canonical_report_commit_survives_generic_finding_write_failure(
    monkeypatch,
    tmp_path,
) -> None:
    source = tmp_path / "finding-write-failure.js"
    source.write_text(
        "\n".join(f'fetch("/api/finding-write-{index}");' for index in range(12)),
        encoding="utf-8",
    )
    config = Config()
    config.cache_dir = tmp_path / "cache"
    config.job_id = "finding-write-failure"
    calls = 0
    active = 0
    peak_active = 0

    async def fail_finding_write(self, finding):
        nonlocal active, calls, peak_active
        calls += 1
        active += 1
        peak_active = max(peak_active, active)
        try:
            await asyncio.sleep(0)
            raise OSError("PRIVATE_FINDING_WRITE_ERROR_CANARY")
        finally:
            active -= 1

    monkeypatch.setattr(FindingStore, "store_finding", fail_finding_write)

    report = await _run_local_analysis(
        paths=[str(source)],
        recursive=True,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )

    assert calls == len(report.findings) > 0
    assert 1 < peak_active <= 16
    assert is_canonical_report(report)
    assert dashboard_analysis_ref(report) is not None
    assert not {
        REPORT_PERSISTENCE_FAILED_CODE,
        REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
    }.intersection(issue.code for issue in report.completeness.issues)
    persisted = await JobRepository(config.cache_dir).get_report(config.job_id, "local", report.id)
    assert persisted is not None
    assert is_canonical_report(persisted)
    assert dashboard_analysis_ref(persisted) == dashboard_analysis_ref(report)


def test_local_report_write_failure_is_not_hidden_by_cli_event_loop(
    monkeypatch,
    tmp_path,
) -> None:
    """The sync CLI and direct async path must observe the same generic-write downgrade."""
    source = tmp_path / "direct-report-write.js"
    source.write_text('fetch("/api/direct-write");', encoding="utf-8")
    config = Config()
    config.cache_dir = tmp_path / "cache"
    config.job_id = "direct-report-write-failure"

    async def fail_report_write(self, report):
        raise OSError("PRIVATE_DIRECT_REPORT_WRITE_CANARY")

    monkeypatch.setattr(FindingStore, "store_report", fail_report_write)

    report = asyncio.run(
        _run_local_analysis(
            paths=[str(source)],
            recursive=True,
            include_json=False,
            verbose=False,
            quiet=True,
            config=config,
        )
    )

    assert not is_canonical_report(report)
    assert dashboard_analysis_ref(report) is None
    assert [issue.code for issue in report.completeness.issues][-1] == (
        REPORT_PERSISTENCE_FAILED_CODE
    )


def test_remote_cli_report_write_failure_keeps_html_without_join_refs(
    monkeypatch,
    tmp_path,
) -> None:
    cache_dir = tmp_path / "cache"
    output_path = tmp_path / "remote-report.html"
    config_path = _write_config(tmp_path, cache_dir=cache_dir, output_path=output_path)
    private_error = "PRIVATE_REMOTE_REPORT_WRITE_ERROR_CANARY"

    async def report_stage_only(self, urls, **options):
        self._seed_urls = list(urls)
        return await self._stage_report(
            list(urls),
            [],
            [],
            CorrelationGraph(),
            **options,
        )

    async def fail_report_write(self, report):
        raise OSError(private_error)

    monkeypatch.setattr(Orchestrator, "run", report_stage_only)
    monkeypatch.setattr(FindingStore, "store_report", fail_report_write)

    result = CliRunner().invoke(
        main,
        [
            "scan",
            "https://example.com",
            "--config",
            str(config_path),
            "--job-id",
            "remote-report-write-failure",
            "--no-headless",
            "--quiet",
        ],
    )

    assert result.exit_code == 0, result.output
    html = output_path.read_text(encoding="utf-8")
    embedded = _island(html, _REPORT_MARKER) + _island(html, _MODEL_MARKER)
    for issues in _embedded_issues(html):
        assert any(issue["code"] == REPORT_PERSISTENCE_FAILED_CODE for issue in issues)
    assert "dashboard-analysis-" not in embedded
    assert "dashboard-finding-" not in embedded
    assert private_error not in html
    reports_path = cache_dir / "remote-report-write-failure" / "reports"
    assert not list(reports_path.glob("*.json"))


@pytest.mark.asyncio
async def test_remote_ownerless_report_stays_private_and_unavailable(tmp_path) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "ownerless-remote-stage"
    FindingStore(cache_dir / job_id)
    config = Config(cache_dir=cache_dir, job_id=job_id)
    orchestrator = Orchestrator(config)

    report = await orchestrator._stage_report(
        ["https://example.com"],
        [],
        [],
        CorrelationGraph(),
    )

    assert orchestrator._storage_owned is False
    assert not is_canonical_report(report)
    assert dashboard_analysis_ref(report) is None
    issue = next(
        item
        for item in report.completeness.issues
        if item.code == REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE
    )
    assert issue.retryable is False
    assert issue.details == {}
    persisted = await FindingStore(cache_dir / job_id).get_latest_report()
    assert persisted is not None
    assert not is_canonical_report(persisted)
    assert dashboard_analysis_ref(persisted) is None
    assert not (cache_dir / job_id / ".owner").exists()
    assert JobRepository(cache_dir).list_job_ids("local") == []


@pytest.mark.asyncio
async def test_remote_report_commit_survives_generic_finding_write_failure(
    monkeypatch,
    tmp_path,
) -> None:
    config = Config(cache_dir=tmp_path / "cache", job_id="remote-finding-failure")
    orchestrator = Orchestrator(config)
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value="/api/persisted",
    )
    calls = 0

    async def fail_finding_write(self, candidate):
        nonlocal calls
        calls += 1
        raise OSError("PRIVATE_REMOTE_FINDING_WRITE_ERROR_CANARY")

    monkeypatch.setattr(FindingStore, "store_finding", fail_finding_write)

    report = await orchestrator._stage_report(
        ["https://example.com"],
        [],
        [finding],
        CorrelationGraph(),
    )

    assert calls == 1
    assert is_canonical_report(report)
    assert dashboard_analysis_ref(report) is not None
    assert not {
        REPORT_PERSISTENCE_FAILED_CODE,
        REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
    }.intersection(item.code for item in report.completeness.issues)
    persisted = await JobRepository(config.cache_dir).get_report(
        config.job_id or "",
        "local",
        report.id,
    )
    assert persisted is not None
    assert persisted.summary.total_findings == 1
    assert is_canonical_report(persisted)


@pytest.mark.asyncio
async def test_remote_resume_repair_write_failure_deprovisions_in_memory_report(
    monkeypatch,
    tmp_path,
) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "remote-resume-write-failure"
    urls = ["https://example.com"]
    config = Config(cache_dir=cache_dir, job_id=job_id, resume=True)
    repository = JobRepository(cache_dir)
    repository.register_owner(job_id, "local")
    report = Report(
        job_id=job_id,
        seed_urls=urls,
        config=embed_report_resume_signature(
            {},
            build_remote_resume_signature(config),
        ),
    )
    store = FindingStore(cache_dir / job_id)
    await store.store_report(report)
    report_path = cache_dir / job_id / "reports" / f"{report.id}.json"
    original_bytes = report_path.read_bytes()

    async def fail_report_write(self, candidate):
        raise OSError("PRIVATE_REMOTE_RESUME_WRITE_ERROR_CANARY")

    monkeypatch.setattr(FindingStore, "store_report", fail_report_write)

    resumed = await BundleInspector(config)._try_resume_report(urls)

    assert resumed is not None
    assert resumed.id == report.id
    assert not is_canonical_report(resumed)
    assert dashboard_analysis_ref(resumed) is None
    assert [item.code for item in resumed.completeness.issues][-1] == (
        REPORT_PERSISTENCE_FAILED_CODE
    )
    assert report_path.read_bytes() == original_bytes
    assert "PRIVATE_REMOTE_RESUME_WRITE_ERROR_CANARY" not in resumed.model_dump_json()


@pytest.mark.asyncio
async def test_remote_report_unsafe_write_still_fails_hard(monkeypatch, tmp_path) -> None:
    config = Config(cache_dir=tmp_path / "cache", job_id="remote-unsafe-write")
    orchestrator = Orchestrator(config)

    async def fail_report_write(self, report):
        raise UnsafePathError("unsafe report path")

    monkeypatch.setattr(FindingStore, "store_report", fail_report_write)

    with pytest.raises(UnsafePathError, match="unsafe report path"):
        await orchestrator._stage_report(
            ["https://example.com"],
            [],
            [],
            CorrelationGraph(),
        )


@pytest.mark.asyncio
async def test_remote_storage_initialization_failure_deprovisions_report(
    monkeypatch,
    tmp_path,
) -> None:
    private_error = "PRIVATE_REMOTE_STORAGE_INIT_ERROR_CANARY"

    def fail_storage_init(self, job_id, principal, **kwargs):
        raise OSError(private_error)

    monkeypatch.setattr(JobRepository, "prepare_job", fail_storage_init)
    orchestrator = Orchestrator(
        Config(cache_dir=tmp_path / "cache", job_id="remote-init-failure")
    )

    report = await orchestrator._stage_report(
        ["https://example.com"],
        [],
        [],
        CorrelationGraph(),
    )

    assert orchestrator._storage_owned is None
    assert orchestrator._artifact_store is None
    assert orchestrator._finding_store is None
    assert not is_canonical_report(report)
    assert dashboard_analysis_ref(report) is None
    assert [item.code for item in report.completeness.issues][-1] == (
        REPORT_PERSISTENCE_FAILED_CODE
    )
    assert private_error not in report.model_dump_json()
