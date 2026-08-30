"""WP-LSR-03 authenticated publication-only recovery regressions.

All secret-shaped strings are synthetic canaries and are not credentials.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from click.testing import CliRunner
from rich.console import Console

import bundleInspector.cli as cli_module
import bundleInspector.reporter.redaction as redaction_module
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.reporter.redaction import sanitize_checkpoint_copy
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    PipelineCheckpoint,
    Report,
    Severity,
    TerminalAnalysisPublicationSnapshotV1,
)


def _finding(canary: str) -> Finding:
    finding = Finding(
        id="synthetic-publication-finding",
        rule_id="synthetic-secret-rule",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Synthetic publication finding",
        evidence=Evidence(
            file_url="https://synthetic.invalid/app.js",
            file_hash="0" * 64,
            line=1,
        ),
        extracted_value=canary,
        value_type="synthetic_test_pattern",
    )
    finding.mask_value()
    return finding


async def _seed_terminal_checkpoint(
    cache_dir: Path,
    *,
    job_id: str,
    canary: str,
    completeness: AnalysisCompleteness | None = None,
    missing_asset: bool = False,
) -> tuple[JobRepository, Path, PipelineCheckpoint]:
    repository = JobRepository(cache_dir)
    job_root, owned = repository.prepare_job(job_id, "local", create=True)
    assert owned and job_root is not None
    source_body = "synthetic source body"
    asset = JSAsset(
        url="https://synthetic.invalid/app.js",
        content=source_body,
        content_hash=hashlib.sha256(source_body.encode("utf-8")).hexdigest(),
    )
    if not missing_asset:
        # Publication recovery needs metadata only. Deliberately never persist the JavaScript body.
        await ArtifactStore(job_root / "artifacts").store_asset_meta(asset)
    report = Report(
        id="terminal-analysis-report",
        job_id=job_id,
        seed_urls=["https://synthetic.invalid"],
        assets=[asset],
        findings=[_finding(canary)],
        completed_at=datetime.now(timezone.utc),
        completeness=completeness or AnalysisCompleteness(),
    )
    finalize_report(report)
    report.compute_summary()
    snapshot = TerminalAnalysisPublicationSnapshotV1.from_finalized_report(report)
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=job_id,
        seed_urls=list(report.seed_urls),
        stage="classify",
        asset_hashes=list(snapshot.asset_hashes),
        findings=[finding.model_copy(deep=True) for finding in snapshot.findings],
        completeness=snapshot.completeness.model_copy(deep=True),
        terminal_analysis_snapshot=snapshot,
    )
    await FindingStore(job_root).store_checkpoint(checkpoint)
    return repository, job_root, checkpoint


def _publish_args(
    *,
    cache_dir: Path,
    job_id: str,
    output: Path,
    output_format: str,
    attempt_id: str,
    resume: bool = False,
    allow_partial: bool = False,
) -> list[str]:
    args = [
        "publish",
        "--job-id",
        job_id,
        "--cache-dir",
        str(cache_dir),
        "--format",
        output_format,
        "--output",
        str(output),
        "--attempt-id",
        attempt_id,
    ]
    if resume:
        args.append("--resume-attempt")
    if allow_partial:
        args.append("--allow-partial-analysis")
    return args


def _install_pipeline_bombs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def forbidden(*_args: object, **_kwargs: object) -> None:
        calls.append("pipeline")
        raise AssertionError("publication-only recovery entered the live pipeline")

    monkeypatch.setattr(cli_module, "_run_scan", forbidden)
    monkeypatch.setattr(cli_module, "_run_local_analysis", forbidden)
    monkeypatch.setattr(cli_module, "BundleInspector", forbidden)
    monkeypatch.setattr(cli_module, "LocalCollector", forbidden)
    monkeypatch.setattr(cli_module, "_build_analyzer", forbidden)
    return calls


@pytest.mark.parametrize("output_format", ["html", "json", "sarif"])
def test_publish_terminal_checkpoint_is_pipeline_free_and_keeps_output_semantics(
    output_format: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canary = "SYNTHETIC_WP_LSR_03_SECRET_CANARY_123456789"
    cache_dir = tmp_path / "cache"
    job_id = f"terminal-{output_format}"
    asyncio.run(
        _seed_terminal_checkpoint(
            cache_dir,
            job_id=job_id,
            canary=canary,
        )
    )
    assert not list((cache_dir / job_id / "artifacts" / "js").glob("*.js"))
    calls = _install_pipeline_bombs(monkeypatch)
    output = tmp_path / f"publication.{output_format}"

    result = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=cache_dir,
            job_id=job_id,
            output=output,
            output_format=output_format,
            attempt_id=f"attempt-{output_format}",
        ),
    )

    assert result.exit_code == 0, result.output
    assert calls == []
    assert "Complete" in result.output
    artifact = output.read_text(encoding="utf-8")
    if output_format == "html":
        assert "<!DOCTYPE html>" in artifact or "<!doctype html>" in artifact
    else:
        parsed = json.loads(artifact)
        if output_format == "sarif":
            assert parsed["version"] == "2.1.0"
        else:
            assert parsed["job_id"] == job_id

    observable = result.output + result.stderr + artifact
    for path in cache_dir.rglob("*"):
        if path.is_file():
            observable += path.read_bytes().decode("utf-8", errors="ignore")
    assert canary not in observable
    assert not list((cache_dir / job_id / "artifacts" / "js").glob("*.js"))


def test_resumed_attempt_is_idempotent_and_renderer_never_resanitizes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "idempotent-terminal"
    repository, job_root, _checkpoint = asyncio.run(
        _seed_terminal_checkpoint(
            cache_dir,
            job_id=job_id,
            canary="SYNTHETIC_IDEMPOTENT_SECRET_987654321",
        )
    )
    output = tmp_path / "idempotent.json"
    args = _publish_args(
        cache_dir=cache_dir,
        job_id=job_id,
        output=output,
        output_format="json",
        attempt_id="stable-attempt",
    )
    first = CliRunner().invoke(cli_module.main, args)
    assert first.exit_code == 0, first.output
    before_generation = asyncio.run(repository.get_report_generation(job_id, "local"))
    assert before_generation is not None
    checkpoint_path = job_root / "checkpoint.json"
    checkpoint_before = checkpoint_path.read_bytes()

    sanitizer_calls = 0

    def forbidden_sanitizer(*_args: object, **_kwargs: object) -> Report:
        nonlocal sanitizer_calls
        sanitizer_calls += 1
        raise AssertionError("authenticated committed retry must not sanitize again")

    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_sanitizer)
    second = CliRunner().invoke(cli_module.main, [*args, "--resume-attempt"])

    assert second.exit_code == 0, second.output
    assert sanitizer_calls == 0
    after_generation = asyncio.run(repository.get_report_generation(job_id, "local"))
    assert after_generation == before_generation
    assert checkpoint_path.read_bytes() == checkpoint_before
    report_ids = asyncio.run(repository.list_report_ids(job_id, "local"))
    assert report_ids == ["publication-" + report_ids[0].removeprefix("publication-")]
    assert len(report_ids) == 1


def test_missing_artifact_writes_raw_free_tier_c_and_preserves_previous_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "missing-artifact-terminal"
    canary = "SYNTHETIC_MISSING_ASSET_SECRET_1122334455"
    repository, job_root, _checkpoint = asyncio.run(
        _seed_terminal_checkpoint(
            cache_dir,
            job_id=job_id,
            canary=canary,
            missing_asset=True,
        )
    )
    store = FindingStore(job_root)
    previous = Report(id="previous-valid-report", job_id=job_id)
    finalize_report(previous)
    previous.compute_summary()
    asyncio.run(store.store_report(previous))
    previous_generation = asyncio.run(repository.get_report_generation(job_id, "local"))
    assert previous_generation is not None

    sanitizer_calls = 0

    def forbidden_sanitizer(*_args: object, **_kwargs: object) -> Report:
        nonlocal sanitizer_calls
        sanitizer_calls += 1
        raise AssertionError(canary)

    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_sanitizer)
    calls = _install_pipeline_bombs(monkeypatch)
    output = tmp_path / "tier-c.json"
    result = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=cache_dir,
            job_id=job_id,
            output=output,
            output_format="json",
            attempt_id="missing-artifact-attempt",
        ),
    )

    assert result.exit_code == 1
    assert calls == []
    assert sanitizer_calls == 0
    assert "Analysis complete; report publication failed" in result.output
    assert "Complete" not in result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["artifact_kind"] == "bundleinspector_publication_failure"
    assert payload["authority"] == {
        "canonical_report": False,
        "dashboard": False,
        "mcp": False,
        "source": False,
        "findings": False,
    }
    assert asyncio.run(repository.list_report_ids(job_id, "local")) == [previous.id]
    assert asyncio.run(repository.get_report_generation(job_id, "local")) == previous_generation
    restored = asyncio.run(repository.get_report(job_id, "local", previous.id))
    assert restored is not None and restored.id == previous.id
    observable = result.output + result.stderr + output.read_text(encoding="utf-8")
    assert canary not in observable


def test_partial_and_legacy_checkpoints_require_explicit_authority(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "legacy-partial"
    canary = "SYNTHETIC_LEGACY_PARTIAL_SECRET_5566778899"
    repository = JobRepository(cache_dir)
    job_root, owned = repository.prepare_job(job_id, "local", create=True)
    assert owned and job_root is not None
    completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="synthetic_timeout",
                stage="analyze",
                message="Synthetic analysis work remained incomplete.",
                retryable=True,
                affected_count=1,
            )
        ],
    )
    checkpoint = PipelineCheckpoint(
        schema_version=2,
        job_id=job_id,
        stage="analyze",
        findings=[_finding(canary)],
        completeness=completeness,
    )
    asyncio.run(FindingStore(job_root).store_checkpoint(checkpoint))

    rejected_output = tmp_path / "legacy-rejected.json"
    rejected = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=cache_dir,
            job_id=job_id,
            output=rejected_output,
            output_format="json",
            attempt_id="legacy-rejected",
        ),
    )
    assert rejected.exit_code == 1
    assert "Complete" not in rejected.output
    assert json.loads(rejected_output.read_text(encoding="utf-8"))["analysis"]["state"] == "partial"
    assert asyncio.run(repository.get_report_generation(job_id, "local")) is None

    accepted_output = tmp_path / "legacy-accepted.json"
    accepted = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=cache_dir,
            job_id=job_id,
            output=accepted_output,
            output_format="json",
            attempt_id="legacy-accepted",
            allow_partial=True,
        ),
    )
    assert accepted.exit_code == 0, accepted.output
    payload = json.loads(accepted_output.read_text(encoding="utf-8"))
    assert payload["completeness"]["status"] == "partial"
    assert canary not in accepted.output + accepted.stderr + accepted_output.read_text(encoding="utf-8")


def test_publish_prints_complete_only_after_requested_output_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "output-order"
    asyncio.run(
        _seed_terminal_checkpoint(
            cache_dir,
            job_id=job_id,
            canary="SYNTHETIC_OUTPUT_ORDER_SECRET_10101010",
        )
    )
    console_output = io.StringIO()
    monkeypatch.setattr(
        cli_module,
        "console",
        Console(file=console_output, force_terminal=False, color_system=None),
    )
    committed: list[Path] = []
    real_publish = cli_module.atomic_publish_text

    def checked_publish(path: Path, payload: str) -> None:
        assert "Complete" not in console_output.getvalue()
        real_publish(path, payload)
        committed.append(path)

    monkeypatch.setattr(cli_module, "atomic_publish_text", checked_publish)
    output = tmp_path / "ordered.json"
    result = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=cache_dir,
            job_id=job_id,
            output=output,
            output_format="json",
            attempt_id="ordered-attempt",
        ),
    )

    assert result.exit_code == 0, result.output
    assert committed == [output]
    assert "Complete" in console_output.getvalue()


def test_public_checkpoint_projection_strips_private_recovery_snapshot(tmp_path: Path) -> None:
    canary = "SYNTHETIC_PRIVATE_CHECKPOINT_SECRET_42424242"
    _repository, _job_root, checkpoint = asyncio.run(
        _seed_terminal_checkpoint(
            tmp_path / "cache",
            job_id="private-checkpoint-projection",
            canary=canary,
        )
    )

    sanitized = sanitize_checkpoint_copy(checkpoint)

    assert sanitized.terminal_analysis_snapshot is None
    assert canary not in sanitized.model_dump_json()


def test_unexpected_resume_failure_still_writes_raw_free_tier_c(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canary = "SYNTHETIC_UNEXPECTED_FAILURE_SECRET_31313131"

    async def unexpected_failure(**_kwargs: object) -> None:
        raise RuntimeError(canary)

    def forbidden_sanitizer(*_args: object, **_kwargs: object) -> Report:
        raise AssertionError("Tier C must not call the sanitizer")

    monkeypatch.setattr(cli_module, "resume_publication_only", unexpected_failure)
    monkeypatch.setattr(redaction_module, "sanitize_report_copy", forbidden_sanitizer)
    output = tmp_path / "unexpected-tier-c.json"
    result = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=tmp_path / "cache",
            job_id="unexpected-failure",
            output=output,
            output_format="json",
            attempt_id="unexpected-attempt",
        ),
    )

    assert result.exit_code == 1
    artifact = output.read_text(encoding="utf-8")
    assert json.loads(artifact)["artifact_kind"] == "bundleinspector_publication_failure"
    assert canary not in result.output + result.stderr + artifact
    assert "Complete" not in result.output


def test_checkpoint_generation_change_after_sanitization_blocks_commit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    job_id = "precommit-generation-change"
    asyncio.run(
        _seed_terminal_checkpoint(
            cache_dir,
            job_id=job_id,
            canary="SYNTHETIC_PRECOMMIT_SECRET_20202020",
        )
    )
    original = JobRepository.checkpoint_generation_matches
    checks = 0

    async def changes_after_sanitization(
        self: JobRepository,
        checked_job_id: str,
        principal_id: str,
        expected: object,
    ) -> bool:
        nonlocal checks
        checks += 1
        if checks == 2:
            return False
        return await original(self, checked_job_id, principal_id, expected)  # type: ignore[arg-type]

    monkeypatch.setattr(
        JobRepository,
        "checkpoint_generation_matches",
        changes_after_sanitization,
    )
    output = tmp_path / "precommit-tier-c.json"
    result = CliRunner().invoke(
        cli_module.main,
        _publish_args(
            cache_dir=cache_dir,
            job_id=job_id,
            output=output,
            output_format="json",
            attempt_id="precommit-attempt",
        ),
    )

    assert checks == 2
    assert result.exit_code == 1
    assert json.loads(output.read_text(encoding="utf-8"))["artifact_kind"] == (
        "bundleinspector_publication_failure"
    )
    repository = JobRepository(cache_dir)
    assert asyncio.run(repository.get_report_generation(job_id, "local")) is None
