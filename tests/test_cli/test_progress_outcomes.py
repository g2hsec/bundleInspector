"""Focused WP-LSR-09 CLI outcome and raw-free observability tests."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

import bundleInspector.cli as cli_module
from bundleInspector.config import Config
from bundleInspector.core.progress import PipelineStage, StageProgress
from bundleInspector.core.publication_resume import PublicationResumeResult
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.publication import (
    PublicationFailureViewV1,
    PublicationState,
    SanitizedReportSnapshotV1,
    sanitize_report_snapshot,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _report(*, partial: bool = False) -> Report:
    completeness = AnalysisCompleteness()
    if partial:
        completeness = AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="parse_timeout",
                    stage="parse",
                    message="A parser stage did not finish",
                    retryable=True,
                )
            ],
        )
    report = Report(seed_urls=["https://example.com"], completeness=completeness)
    report.compute_summary()
    return report


def _capture_console(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    output = io.StringIO()
    monkeypatch.setattr(
        cli_module,
        "console",
        Console(file=output, force_terminal=False, color_system=None),
    )
    return output


def test_partial_analysis_is_explicit_and_keeps_exit_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _capture_console(monkeypatch)

    async def partial_scan(*_args: object, **_kwargs: object) -> Report:
        return _report(partial=True)

    monkeypatch.setattr(cli_module, "_run_scan", partial_scan)
    monkeypatch.setattr(cli_module, "atomic_publish_text", lambda *_args: None)

    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--no-banner",
            "--no-headless",
            "--format",
            "json",
            "--output",
            str(tmp_path / "partial.json"),
        ],
    )

    rendered = output.getvalue()
    flat_rendered = " ".join(rendered.split())
    assert result.exit_code == 0, result.output
    assert "Analysis partial; requested output complete" in rendered
    assert "\nComplete\n" not in rendered
    assert "analysis=partial publication=complete output=complete outcome=success_partial" in flat_rendered


def test_complete_waits_for_primary_and_side_output_commits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _capture_console(monkeypatch)
    events: list[str] = []

    async def completed_scan(*_args: object, **_kwargs: object) -> Report:
        return _report()

    def primary_commit(*_args: object) -> None:
        assert "Complete" not in output.getvalue()
        events.append("primary")

    def wordlist(*_args: object, **_kwargs: object) -> None:
        assert "Complete" not in output.getvalue()
        events.append("wordlist")

    def api_map(*_args: object, **_kwargs: object) -> None:
        assert "Complete" not in output.getvalue()
        events.append("api-map")

    monkeypatch.setattr(cli_module, "_run_scan", completed_scan)
    monkeypatch.setattr(cli_module, "atomic_publish_text", primary_commit)
    monkeypatch.setattr(cli_module, "_generate_wordlist", wordlist)
    monkeypatch.setattr(cli_module, "_generate_api_map", api_map)

    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--no-banner",
            "--no-headless",
            "--wordlist",
            "endpoints",
            "--api-map",
            "--format",
            "json",
            "--output",
            str(tmp_path / "complete.json"),
        ],
    )

    assert result.exit_code == 0, result.output
    assert events == ["primary", "wordlist", "api-map"]
    assert "Complete" in output.getvalue()


def test_renderer_failure_is_raw_free_and_does_not_downgrade_publication(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "WP_LSR_09_RENDER_EXCEPTION_CANARY_71C4"
    output = _capture_console(monkeypatch)
    report = _report()
    report.warnings.append(raw_canary)
    delegate = JSONReporter()

    async def completed_scan(*_args: object, **_kwargs: object) -> Report:
        return report

    class FailingNominalReporter:
        def generate_publication(self, publication: object) -> str:
            if isinstance(publication, SanitizedReportSnapshotV1):
                raise RuntimeError(raw_canary)
            assert isinstance(publication, PublicationFailureViewV1)
            return delegate.generate_publication(publication)

    monkeypatch.setattr(cli_module, "_run_scan", completed_scan)
    monkeypatch.setattr(cli_module, "_build_reporter", lambda _config: FailingNominalReporter())
    artifact_path = tmp_path / "renderer-failure.json"

    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--no-banner",
            "--no-headless",
            "--format",
            "json",
            "--output",
            str(artifact_path),
        ],
    )

    artifact = artifact_path.read_text(encoding="utf-8")
    observable = result.output + result.stderr + output.getvalue() + artifact
    flat_observable = " ".join(observable.split())
    assert result.exit_code == 1
    assert "Analysis complete; requested output failed" in observable
    assert "publication=complete output=failure_artifact outcome=failed" in flat_observable
    assert "A raw-free failure artifact was committed" in observable
    assert raw_canary not in observable
    payload = json.loads(artifact)
    assert payload["artifact_kind"] == "bundleinspector_publication_failure"
    assert payload["authority"]["canonical_report"] is False
    assert payload["authority"]["mcp"] is False


def test_publish_renderer_fallback_preserves_durable_complete_manifest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "WP_LSR_09_PUBLISH_RENDER_CANARY_C503"
    output = _capture_console(monkeypatch)
    report = _report()
    finalize_report(report)
    snapshot = sanitize_report_snapshot(report)
    assert isinstance(snapshot, SanitizedReportSnapshotV1)
    assert snapshot.manifest.canonical is True
    writes: list[dict[str, object]] = []

    class AttemptStore:
        def write(self, **payload: object) -> None:
            writes.append(payload)

    resumed = PublicationResumeResult(
        report=report,
        publication=snapshot,
        attempt_id=snapshot.manifest.attempt_id,
        reused_canonical=False,
        _attempt_store=AttemptStore(),  # type: ignore[arg-type]
        _binding={"schema_version": 1},
        _report_id=report.id,
    )
    delegate = JSONReporter()

    async def resume(**_kwargs: object) -> PublicationResumeResult:
        return resumed

    class FailingNominalReporter:
        def generate_publication(self, publication: object) -> str:
            if isinstance(publication, SanitizedReportSnapshotV1):
                raise RuntimeError(raw_canary)
            assert isinstance(publication, PublicationFailureViewV1)
            return delegate.generate_publication(publication)

    monkeypatch.setattr(cli_module, "resume_publication_only", resume)
    monkeypatch.setattr(cli_module, "_build_reporter", lambda _config: FailingNominalReporter())
    artifact_path = tmp_path / "publish-renderer-failure.json"
    result = CliRunner().invoke(
        cli_module.main,
        [
            "publish",
            "--job-id",
            "wp-lsr-09-publish-job",
            "--cache-dir",
            str(tmp_path / "cache"),
            "--format",
            "json",
            "--output",
            str(artifact_path),
        ],
    )

    observable = result.output + result.stderr + output.getvalue()
    assert result.exit_code == 1
    assert raw_canary not in observable + artifact_path.read_text(encoding="utf-8")
    assert len(writes) == 1
    assert writes[0]["manifest"].publication_state is PublicationState.COMPLETE
    assert writes[0]["output_state"] == "failure_artifact"


def test_atomic_output_failure_is_nonzero_fixed_and_raw_free(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "WP_LSR_09_ATOMIC_EXCEPTION_CANARY_8D32"
    output = _capture_console(monkeypatch)

    async def completed_scan(*_args: object, **_kwargs: object) -> Report:
        return _report()

    def failed_commit(*_args: object) -> None:
        raise RuntimeError(raw_canary)

    monkeypatch.setattr(cli_module, "_run_scan", completed_scan)
    monkeypatch.setattr(cli_module, "atomic_publish_text", failed_commit)
    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--verbose",
            "--no-banner",
            "--no-headless",
            "--format",
            "json",
            "--output",
            str(tmp_path / "failed.json"),
        ],
    )

    observable = result.output + result.stderr + output.getvalue()
    assert result.exit_code == 1
    assert "Analysis complete; requested output failed" in observable
    assert "Recovery code: output_commit_failed" in observable
    assert "Complete" not in observable
    assert raw_canary not in observable


def test_cancelled_scan_has_typed_nonzero_raw_free_terminal_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "WP_LSR_09_CANCEL_CANARY_E1A5"
    output = _capture_console(monkeypatch)

    async def cancelled_scan(*_args: object, **_kwargs: object) -> Report:
        raise asyncio.CancelledError(raw_canary)

    monkeypatch.setattr(cli_module, "_run_scan", cancelled_scan)
    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--no-banner",
            "--no-headless",
            "--output",
            str(tmp_path / "cancelled.json"),
        ],
    )

    observable = result.output + result.stderr + output.getvalue()
    assert result.exit_code == 1
    assert "Scan cancelled" in observable
    assert "collection=cancelled" in observable
    assert "output=cancelled outcome=cancelled" in observable
    assert "Complete" not in observable
    assert raw_canary not in observable


def test_mid_analysis_cancellation_preserves_completed_collection_axis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "WP_LSR_09_MID_ANALYSIS_CANCEL_CANARY_61FD"
    output = _capture_console(monkeypatch)

    class CancellingFinder:
        def __init__(self, **callbacks: object) -> None:
            self.callbacks = callbacks

        async def scan(self, _urls: list[str]) -> Report:
            callback = self.callbacks["on_stage_start"]
            assert callable(callback)
            callback(PipelineStage.PARSE)
            raise asyncio.CancelledError(raw_canary)

    monkeypatch.setattr(cli_module, "BundleInspector", CancellingFinder)
    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--no-banner",
            "--no-headless",
            "--output",
            str(tmp_path / "cancelled-mid-analysis.json"),
        ],
    )

    observable = " ".join((result.output + result.stderr + output.getvalue()).split())
    assert result.exit_code == 1
    assert "collection=complete analysis=cancelled" in observable
    assert "publication=not_started output=cancelled outcome=cancelled" in observable
    assert raw_canary not in observable


def test_finding_gate_retains_exit_two_after_output_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    output = _capture_console(monkeypatch)
    report = _report()
    report.findings.append(
        Finding(
            rule_id="gate-test",
            category=Category.CONFIG,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Synthetic gate finding",
            evidence=Evidence(file_url="synthetic.js", file_hash="1" * 64, line=1),
            extracted_value="synthetic-gate-value",
        )
    )
    report.compute_summary()
    committed = False

    async def completed_scan(*_args: object, **_kwargs: object) -> Report:
        return report

    def commit(*_args: object) -> None:
        nonlocal committed
        assert "Complete" not in output.getvalue()
        committed = True

    monkeypatch.setattr(cli_module, "_run_scan", completed_scan)
    monkeypatch.setattr(cli_module, "atomic_publish_text", commit)
    result = CliRunner().invoke(
        cli_module.main,
        [
            "scan",
            "https://example.com",
            "--no-banner",
            "--no-headless",
            "--fail-on",
            "high",
            "--format",
            "json",
            "--output",
            str(tmp_path / "gate.json"),
        ],
    )

    assert committed is True
    assert result.exit_code == 2
    assert "Complete" in output.getvalue()
    assert "exit 2" in output.getvalue()


def test_stage_telemetry_excludes_legacy_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_canary = "WP_LSR_09_LEGACY_DETAIL_CANARY_4BB7"
    output = _capture_console(monkeypatch)
    events: list[dict[str, object]] = []

    class CapturingLogger:
        def info(self, event: str, **payload: object) -> None:
            if event == "pipeline_stage_terminal":
                events.append(payload)

    class FakeFinder:
        def __init__(self, **callbacks: object) -> None:
            self.callbacks = callbacks

        async def scan(self, _urls: list[str]) -> Report:
            detail_callback = self.callbacks["on_stage_detail"]
            callback = self.callbacks["on_stage_complete"]
            assert callable(detail_callback)
            assert callable(callback)
            detail_callback(PipelineStage.PARSE, raw_canary)
            callback(
                PipelineStage.PARSE,
                StageProgress(
                    stage=PipelineStage.PARSE,
                    total=2,
                    completed=1,
                    failed=1,
                    detail=raw_canary,
                ),
            )
            return _report()

    monkeypatch.setattr(cli_module, "logger", CapturingLogger())
    monkeypatch.setattr(cli_module, "BundleInspector", FakeFinder)
    asyncio.run(
        cli_module._run_scan(
            ["https://example.com"],
            Config(),
            quiet=False,
            debug=True,
        )
    )

    assert len(events) == 1
    assert events[0] == {
        "schema_version": 1,
        "stage": "parse",
        "total_units": 2,
        "completed_units": 1,
        "failed_units": 1,
        "state": "partial",
        "retryable": False,
        "error_code": "analysis_partial",
    }
    assert raw_canary not in json.dumps(events[0], sort_keys=True)
    assert raw_canary not in output.getvalue()


def test_legacy_all_failed_stage_does_not_invent_partial_retry_authority() -> None:
    event = cli_module._stage_terminal_event(
        PipelineStage.ANALYZE,
        StageProgress(
            stage=PipelineStage.ANALYZE,
            total=2,
            completed=0,
            failed=2,
            detail="ignored raw legacy detail",
        ),
    )

    assert event.to_payload() == {
        "stage": "analyze",
        "total_units": 2,
        "completed_units": 0,
        "failed_units": 2,
        "state": "failed",
        "retryable": False,
        "error_code": "analysis_failed",
    }
