"""
BundleInspector CLI interface.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import json
import logging
import sys
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import Any, Literal, cast

import click
import structlog
from click.core import ParameterSource
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from bundleInspector import __version__
from bundleInspector.collector.local import LocalCollector
from bundleInspector.config import (
    Config,
    CrawlerConfig,
    LogLevel,
    OutputFormat,
    normalize_output_locale,
)
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.asset_analyzer import _virtual_event_summary
from bundleInspector.core.checkpoint_schedule import DurableCheckpointSchedule
from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    ensure_correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.download_surface import (
    download_surfaces,
    risk_label,
)
from bundleInspector.core.orchestrator import BundleInspector
from bundleInspector.core.progress import (
    MAX_PROGRESS_COUNTER,
    AnalysisState,
    CollectionState,
    JobOutcome,
    JobTerminalStateV1,
    PipelineStage,
    ProgressErrorCode,
    RequestedOutputState,
    StageProgress,
    StageTerminalEventV1,
    StageTerminalState,
)
from bundleInspector.core.progress import (
    PublicationState as ProgressPublicationState,
)
from bundleInspector.core.publication_resume import resume_publication_only
from bundleInspector.core.report_finalizer import (
    correlation_graph_completeness_issue,
    finalize_report,
    finalize_report_for_output,
    is_canonical_report,
    mark_report_presentation_only,
)
from bundleInspector.core.resume_policy import (
    build_local_resume_signature,
    build_stage_state_with_resume_signature,
    checkpoint_matches_resume_signature,
    embed_report_resume_signature,
    report_matches_resume_signature,
)
from bundleInspector.core.runtime_observation import (
    mark_runtime_observation,
    runtime_observation_marker,
)
from bundleInspector.core.text_decode import decode_js_bytes
from bundleInspector.core.triage import (
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.publication import (
    PublicationDegradedViewV1,
    PublicationFailureCode,
    PublicationFailureViewV1,
    PublicationPhase,
    PublicationResultV1,
    SanitizedReportSnapshotV1,
    begin_publication_attempt,
    fail_publication_attempt,
    publication_result_for,
    raw_free_publication_failure,
    sanitize_report_snapshot,
)
from bundleInspector.reporter.publication import (
    PublicationState as ReportPublicationState,
)
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError, atomic_publish_text
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import (
    CompletenessStatus,
    Finding,
    JSAsset,
    PipelineCheckpoint,
    Report,
)

console = Console()
logger = structlog.get_logger()

# Severity ordering (ascending) for the --fail-on CI gate.
_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True, slots=True)
class _RequestedOutputResult:
    """Internal requested-output result without exception or user-input fields."""

    publication: PublicationResultV1
    state: RequestedOutputState
    error_code: ProgressErrorCode | None = None
    output_committed: bool = False
    failure_artifact_committed: bool = False


class _PipelineCancelled(asyncio.CancelledError):
    """Cancellation carrying only closed terminal axes, never exception text."""

    def __init__(self, state: JobTerminalStateV1) -> None:
        super().__init__()
        self.state = state


_COLLECTION_ISSUE_STAGES = frozenset({"collect", "crawl", "download", "discovery"})


def _bounded_progress_counter(value: object) -> int:
    if type(value) is not int:
        return 0
    return min(MAX_PROGRESS_COUNTER, max(0, value))


def _raw_free_stage_detail(detail: object) -> str:
    """Map legacy free-form detail to a small allowlist without echoing its content."""
    if type(detail) is not str:
        return "working"
    candidate = detail[:256].casefold()
    if "elapsed" in candidate or "heartbeat" in candidate:
        return "heartbeat"
    if "sourcemap" in candidate:
        return "sourcemap"
    if "beautif" in candidate or "normaliz" in candidate:
        return "normalize"
    if "checkpoint" in candidate or "persist" in candidate:
        return "checkpoint"
    return "working"


def _stage_terminal_event(
    stage: PipelineStage,
    progress: StageProgress,
) -> StageTerminalEventV1:
    """Project legacy stage counters into the closed raw-free telemetry shape."""
    completed = _bounded_progress_counter(progress.completed)
    failed = min(
        _bounded_progress_counter(progress.failed),
        MAX_PROGRESS_COUNTER - completed,
    )
    total = _bounded_progress_counter(progress.total)
    if total:
        total = max(total, completed + failed)
    partial = failed > 0
    all_failed = partial and completed == 0 and total > 0 and failed >= total
    collection_stage = stage in {PipelineStage.CRAWL, PipelineStage.DOWNLOAD}
    return StageTerminalEventV1(
        stage=stage,
        total_units=total,
        completed_units=completed,
        failed_units=failed,
        state=(
            StageTerminalState.FAILED
            if all_failed
            else StageTerminalState.PARTIAL if partial else StageTerminalState.COMPLETE
        ),
        # Legacy counters have no typed retry policy. Do not invent retry authority.
        retryable=False,
        error_code=(
            ProgressErrorCode.COLLECTION_FAILED
            if all_failed and collection_stage
            else ProgressErrorCode.ANALYSIS_FAILED
            if all_failed
            else ProgressErrorCode.COLLECTION_PARTIAL
            if partial and collection_stage
            else ProgressErrorCode.ANALYSIS_PARTIAL
            if partial
            else None
        ),
    )


def _analysis_axis_state(
    report: Report | None,
    publication: PublicationResultV1,
) -> AnalysisState:
    value = (
        report.completeness.status.value
        if report is not None
        else publication.manifest.analysis_state
    )
    return {
        CompletenessStatus.COMPLETE.value: AnalysisState.COMPLETE,
        CompletenessStatus.PARTIAL.value: AnalysisState.PARTIAL,
        CompletenessStatus.FAILED.value: AnalysisState.FAILED,
        CompletenessStatus.CANCELLED.value: AnalysisState.CANCELLED,
    }.get(value, AnalysisState.NOT_STARTED)


def _collection_axis_state(report: Report | None) -> CollectionState:
    if report is None:
        return CollectionState.NOT_STARTED
    collection_incomplete = any(
        issue.stage.lower() in _COLLECTION_ISSUE_STAGES
        for issue in report.completeness.issues
    )
    if not collection_incomplete:
        return CollectionState.COMPLETE
    if report.completeness.status is CompletenessStatus.CANCELLED:
        return CollectionState.CANCELLED
    if report.completeness.status is CompletenessStatus.FAILED:
        return CollectionState.FAILED
    return CollectionState.PARTIAL


def _publication_axis_state(publication: PublicationResultV1) -> ProgressPublicationState:
    return ProgressPublicationState(publication.manifest.publication_state.value)


def _terminal_state(
    report: Report | None,
    publication: PublicationResultV1,
    requested_output: RequestedOutputState,
    *,
    collection: CollectionState | None = None,
) -> JobTerminalStateV1:
    return JobTerminalStateV1(
        collection=collection or _collection_axis_state(report),
        analysis=_analysis_axis_state(report, publication),
        publication=_publication_axis_state(publication),
        requested_output=requested_output,
    )


def _print_terminal_state(state: JobTerminalStateV1) -> None:
    payload = state.to_payload()
    console.print(
        "[dim]Status: "
        f"collection={payload['collection']} "
        f"analysis={payload['analysis']} "
        f"publication={payload['publication']} "
        f"output={payload['requested_output']} "
        f"outcome={payload['outcome']}[/dim]"
    )


def _finalize_requested_output(
    report: Report | None,
    result: _RequestedOutputResult,
    *,
    output_path: Path,
    quiet: bool,
    collection: CollectionState | None = None,
    show_summary: bool = False,
    show_chains: bool = False,
    first_party_only: bool = False,
) -> JobTerminalStateV1:
    """Print one honest terminal result after every requested output operation settles."""
    state = _terminal_state(
        report,
        result.publication,
        result.state,
        collection=collection,
    )
    if state.outcome in {JobOutcome.SUCCESS, JobOutcome.SUCCESS_PARTIAL}:
        if not quiet:
            if state.outcome is JobOutcome.SUCCESS:
                console.print("[green]Complete[/green]")
            else:
                console.print("[yellow]Analysis partial; requested output complete[/yellow]")
            if show_summary and report is not None:
                _print_summary(
                    report,
                    show_chains=show_chains,
                    first_party_only=first_party_only,
                )
            console.print(f"\n[green]Report saved to: {output_path}[/green]")
            _print_terminal_state(state)
        return state

    if state.publication is not ProgressPublicationState.COMPLETE:
        console.print("[red]Analysis complete; report publication failed[/red]")
        code = result.publication.manifest.error_code
        recovery_code = code.value if code is not None else ProgressErrorCode.PUBLICATION_FAILED.value
    else:
        console.print("[red]Analysis complete; requested output failed[/red]")
        recovery_code = (
            result.error_code or ProgressErrorCode.OUTPUT_COMMIT_FAILED
        ).value
        if result.publication.manifest.canonical:
            console.print("[yellow]Canonical publication remains available[/yellow]")
    if result.failure_artifact_committed:
        console.print("[yellow]A raw-free failure artifact was committed[/yellow]")
    console.print(f"[yellow]Recovery code: {recovery_code}[/yellow]")
    _print_terminal_state(state)
    sys.exit(1)


def _exit_cancelled(label: str, state: JobTerminalStateV1) -> None:
    console.print(f"\n[yellow]{label} cancelled[/yellow]")
    _print_terminal_state(state)
    sys.exit(1)


def _exit_operational_failure(label: str, state: JobTerminalStateV1) -> None:
    console.print(f"\n[red]Error: {label} failed[/red]")
    _print_terminal_state(state)
    sys.exit(1)


def _apply_fail_on_gate(report: Report, fail_on: str | None) -> None:
    """Exit with code 2 if any finding meets or exceeds the --fail-on severity.

    Distinct from exit 1 (tool error / interrupt): exit 2 means the scan ran fine and
    found something at or above the configured gate. Intended for CI. No-op when unset.
    The report is already written by the time this runs, so the artifact is preserved.
    """
    if not fail_on:
        return
    threshold = fail_on.lower()
    if threshold not in _SEVERITY_ORDER:
        return
    min_rank = _SEVERITY_ORDER.index(threshold)
    matched = [
        f for f in (report.findings or [])
        if finding_effective_severity(f) in _SEVERITY_ORDER
        and _SEVERITY_ORDER.index(finding_effective_severity(f)) >= min_rank
    ]
    if matched:
        console.print(
            f"[red]✗ fail-on gate: {len(matched)} actionable finding(s) at effective severity "
            f">= {threshold} (exit 2)[/red]"
        )
        sys.exit(2)


# DQ-O04: risk-tier ordering, most severe (P0) to least (P3), for the output.min_risk_tier filter.
_RISK_TIER_ORDER = ["P0", "P1", "P2", "P3"]


def _apply_output_filters(report: Report, config: Config) -> Report:
    """Return a report for RENDERING with findings dropped below output.min_severity / more lenient
    than output.min_risk_tier (DQ-O04: these thresholds were declared but never applied). A finding
    is kept only if it meets BOTH minimums; a finding with no risk_tier bypasses the tier filter.
    Defaults (info / P3) are the most permissive, so the default run renders the same report.

    IMPORTANT: this does NOT mutate the input report. Output verbosity must not silently weaken the
    --fail-on CI gate (or the wordlist / api-map), which continue to see EVERY detected finding; only
    the rendered report file is filtered. Returns the original report when fully permissive."""
    out = getattr(config, "output", None)
    if out is None:
        return report
    min_sev = str(getattr(out, "min_severity", "info") or "info").lower()
    min_tier = str(getattr(out, "min_risk_tier", "P3") or "P3").upper()
    sev_floor = _SEVERITY_ORDER.index(min_sev) if min_sev in _SEVERITY_ORDER else 0
    tier_ceiling = (
        _RISK_TIER_ORDER.index(min_tier) if min_tier in _RISK_TIER_ORDER else len(_RISK_TIER_ORDER) - 1
    )
    kept = []
    for f in (report.findings or []):
        sev = finding_effective_severity(f)
        if sev not in _SEVERITY_ORDER or _SEVERITY_ORDER.index(sev) < sev_floor:
            continue
        tier = finding_effective_risk_tier(f)
        if tier in _RISK_TIER_ORDER and _RISK_TIER_ORDER.index(tier) > tier_ceiling:
            continue
        kept.append(f)
    content_transform = (
        not out.include_snippets
        or out.snippet_context_lines != 3
        or not out.include_ast
    )
    fully_permissive = sev_floor == 0 and tier_ceiling == len(_RISK_TIER_ORDER) - 1
    if fully_permissive and not content_transform:
        return report

    rendered = report.model_copy(deep=True)
    rendered.findings = [finding.model_copy(deep=True) for finding in kept]

    def crop_snippet(text: str, bounds: tuple[int, int], line: int, context: int) -> tuple[str, tuple[int, int]]:
        if not text:
            return "", bounds
        lines = text.splitlines()
        first = bounds[0] if bounds and bounds[0] > 0 else max(1, line - (len(lines) // 2))
        start = max(first, line - context)
        end = min(first + len(lines) - 1, line + context)
        return "\n".join(lines[start - first:end - first + 1]), (start, end)

    for finding in rendered.findings:
        if not out.include_snippets:
            finding.evidence.snippet = ""
            finding.evidence.snippet_lines = (0, 0)
            for key in ("matched_text", "original_snippet", "original_snippet_lines"):
                finding.metadata.pop(key, None)
        else:
            snippet, bounds = crop_snippet(
                finding.evidence.snippet,
                finding.evidence.snippet_lines,
                finding.evidence.line,
                out.snippet_context_lines,
            )
            finding.evidence.snippet = snippet
            finding.evidence.snippet_lines = bounds
            original = finding.metadata.get("original_snippet")
            original_bounds = finding.metadata.get("original_snippet_lines")
            if isinstance(original, str) and isinstance(original_bounds, (list, tuple)):
                original_line = finding.evidence.original_line or finding.evidence.line
                cropped, cropped_bounds = crop_snippet(
                    original,
                    (int(original_bounds[0]), int(original_bounds[1])),
                    original_line,
                    out.snippet_context_lines,
                )
                finding.metadata["original_snippet"] = cropped
                finding.metadata["original_snippet_lines"] = list(cropped_bounds)
        if not out.include_ast:
            finding.evidence.ast_node_type = ""
            finding.metadata.pop("ast_path", None)
    rendered.compute_summary()
    return rendered


STAGE_LABELS = {
    PipelineStage.CRAWL: "Crawl",
    PipelineStage.DOWNLOAD: "Download",
    PipelineStage.NORMALIZE: "Normalize",
    PipelineStage.PARSE: "Parse",
    PipelineStage.ANALYZE: "Analyze",
    PipelineStage.CORRELATE: "Correlate",
    PipelineStage.CLASSIFY: "Classify",
    PipelineStage.REPORT: "Report",
}


def print_banner() -> None:
    """Print the banner."""
    banner = r"""
 ____                  _ _      ___                           __                 _
| __ ) _   _ _ __   __| | | ___|_ _|_ __  ___ _ __   ___  ___/ _| ___  _ __   __| |
|  _ \| | | | '_ \ / _` | |/ _ \| || '_ \/ __| '_ \ / _ \/ __| |_ / _ \| '__| / _` |
| |_) | |_| | | | | (_| | |  __/| || | | \__ \ |_) |  __/ (__|  _| (_) | |   | (_| |
|____/ \__,_|_| |_|\__,_|_|\___|___|_| |_|___/ .__/ \___|\___|_|  \___/|_|    \__,_|
                                             |_|
"""
    subtitle = f"v{__version__}  JavaScript Security Analyzer"
    console.print(
        Panel(
            f"[bold blue]{banner}[/bold blue]\n[dim]{subtitle}[/dim]",
            border_style="blue",
        )
    )


def _stage_label(stage: PipelineStage) -> str:
    """Return a user-facing stage label."""
    return STAGE_LABELS.get(stage, stage.value.replace("_", " ").title())


def _configure_cli_logging(*, debug: bool, verbose: bool, quiet: bool) -> None:
    """Configure console logging for the current CLI invocation."""
    if debug:
        level = logging.DEBUG
    elif verbose:
        level = logging.INFO
    elif quiet:
        level = logging.ERROR
    else:
        level = logging.WARNING

    logging.basicConfig(
        level=level,
        format="%(message)s",
        stream=sys.stderr,
        force=True,
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("asyncio").setLevel(logging.WARNING)

    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.processors.TimeStamper(fmt="%H:%M:%S"),
            structlog.stdlib.add_log_level,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.dev.ConsoleRenderer(colors=False),
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )


def _print_runtime_context(
    *,
    mode: str,
    target_count: int,
    config: Config,
    debug: bool,
    extra_fields: dict[str, str] | None = None,
) -> None:
    """Print a concise runtime header and optional debug details."""
    summary_bits = [f"[bold cyan]{mode}[/bold cyan]", f"targets={target_count}"]

    if mode == "Remote scan":
        summary_bits.extend(
            [
                f"headless={'on' if config.crawler.use_headless else 'off'}",
                f"depth={config.crawler.max_depth}",
                f"rate={config.crawler.rate_limit}s",
            ]
        )

    if config.resume:
        summary_bits.append("resume=on")
    if config.job_id:
        summary_bits.append(f"job={config.job_id}")

    if extra_fields:
        summary_bits.extend(f"{key}={value}" for key, value in extra_fields.items())

    console.print(" | ".join(summary_bits))

    if not debug:
        console.print()
        return

    debug_table = Table(title="Debug Runtime Context", show_header=True)
    debug_table.add_column("Key", style="cyan")
    debug_table.add_column("Value", style="white")

    rows = {
        "log_level": config.log_level.value,
        "cache_dir": str(config.cache_dir),
        "output_format": config.output.format.value,
        "rules_file": str(config.rules.custom_rules_file) if config.rules.custom_rules_file else "-",
        "scope_patterns": str(len(config.scope.allowed_domains)),
    }
    if mode == "Remote scan":
        rows.update(
            {
                "max_pages": str(config.crawler.max_pages),
                "max_js_files": str(config.crawler.max_js_files),
                "explore_routes": str(config.crawler.explore_routes).lower(),
                "max_route_exploration": str(config.crawler.max_route_exploration),
            }
        )
    if extra_fields:
        rows.update(extra_fields)

    for key, value in rows.items():
        debug_table.add_row(key, value)

    console.print(debug_table)
    console.print()


def _force_utf8_console() -> None:
    """Make stdout/stderr use UTF-8 so non-ASCII findings/logs never crash on a
    legacy console codec (e.g. cp949 on Korean Windows). Without this the tool
    would depend on the user exporting PYTHONIOENCODING. Safe no-op when a stream
    doesn't support reconfiguration."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def _silence_proactor_shutdown_noise() -> None:
    """Windows only: the Proactor event loop GCs subprocess/pipe transports AFTER the loop
    is closed (e.g. after asyncio.run() returns). Their __del__ then builds an "unclosed
    transport" repr that calls fileno() on an already-closed pipe, printing harmless
    'Exception ignored in ... __del__ ... I/O operation on closed pipe' / 'Event loop is
    closed' noise -- Playwright's Node driver subprocess triggers this. Swallow ONLY those
    two benign messages in the transport __del__s; re-raise anything else."""
    if sys.platform != "win32":
        return
    try:
        from asyncio.base_subprocess import BaseSubprocessTransport
        from asyncio.proactor_events import _ProactorBasePipeTransport
    except Exception:
        return

    _benign = ("Event loop is closed", "I/O operation on closed pipe")

    def _wrap(cls: type[Any]) -> None:
        original = getattr(cls, "__del__", None)
        if original is None or getattr(original, "_bi_silenced", False):
            return

        @functools.wraps(original)
        def _quiet_del(self: Any, *args: Any, **kwargs: Any) -> None:
            try:
                original(self, *args, **kwargs)
            except (RuntimeError, ValueError) as exc:
                if str(exc) not in _benign:
                    raise

        cast(Any, _quiet_del)._bi_silenced = True
        cls.__del__ = _quiet_del

    _wrap(_ProactorBasePipeTransport)
    _wrap(BaseSubprocessTransport)


@click.group()
@click.version_option(version=__version__)
def main() -> None:
    """BundleInspector - JavaScript Security Analysis Tool.

    Analyze JavaScript files to find hidden APIs, secrets,
    internal domains, feature flags, and debug endpoints.
    """
    _force_utf8_console()
    _silence_proactor_shutdown_noise()


def _normalize_locale_option(
    _ctx: click.Context,
    _param: click.Parameter,
    value: str | None,
) -> str | None:
    if value is None:
        return None
    try:
        return normalize_output_locale(value)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc


@main.command("publish")
@click.option("--job-id", required=True, help="Existing owned job id")
@click.option(
    "--from-checkpoint",
    "checkpoint_selector",
    type=click.Choice(["latest-terminal-analysis"]),
    default="latest-terminal-analysis",
    show_default=True,
    help="Authenticated checkpoint selector",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "html", "sarif"]),
    default="html",
    show_default=True,
)
@click.option(
    "--output",
    "output_file",
    type=click.Path(path_type=Path),
    required=True,
    help="New requested output path",
)
@click.option(
    "--cache-dir",
    type=click.Path(path_type=Path, file_okay=False),
    default=lambda: Path.home() / ".bundleInspector" / "cache",
    show_default="~/.bundleInspector/cache",
    help="Existing BundleInspector cache root",
)
@click.option(
    "--locale",
    callback=_normalize_locale_option,
    default="en",
    show_default=True,
    help="Dashboard locale: en, ko, auto, or a matching language tag",
)
@click.option("--attempt-id", help="Portable publication attempt id")
@click.option(
    "--resume-attempt",
    is_flag=True,
    help="Authenticate and reuse --attempt-id without advancing report HEAD again",
)
@click.option(
    "--allow-partial-analysis",
    is_flag=True,
    help="Explicitly permit an incomplete/legacy analysis snapshot and mark it partial",
)
def publish(
    job_id: str,
    checkpoint_selector: str,
    output_format: str,
    output_file: Path,
    cache_dir: Path,
    locale: str,
    attempt_id: str | None,
    resume_attempt: bool,
    allow_partial_analysis: bool,
) -> None:
    """Publish an existing authenticated analysis checkpoint without revisiting the target."""
    if checkpoint_selector != "latest-terminal-analysis":
        raise click.UsageError("unsupported checkpoint selector")
    if resume_attempt and attempt_id is None:
        raise click.UsageError("--resume-attempt requires --attempt-id")

    config = Config.model_validate(
        {
            "cache_dir": cache_dir,
            "job_id": job_id,
            "output": {
                "format": output_format,
                "output_file": output_file,
                "locale": locale,
            },
        }
    )
    reporter = _build_reporter(config)

    publication: PublicationResultV1 | None = None
    try:
        result = asyncio.run(
            resume_publication_only(
                cache_dir=cache_dir,
                job_id=job_id,
                principal_id="local",
                requested_format=cast(Literal["html", "json", "sarif"], output_format),
                allow_partial_analysis=allow_partial_analysis,
                attempt_id=attempt_id,
                resume_attempt=resume_attempt,
            )
        )
        publication = result.publication
        if result.report is None:
            requested_output = _commit_publication_output(
                publication,
                reporter=reporter,
                output_path=output_file,
            )
        else:
            requested_output = _publish_requested_report(
                result.report,
                reporter=reporter,
                config=config,
                output_path=output_file,
            )
            publication = requested_output.publication
        try:
            result.record_output(
                publication=requested_output.publication,
                succeeded=requested_output.output_committed,
                failure_artifact=requested_output.failure_artifact_committed,
            )
        except Exception:
            requested_output = _RequestedOutputResult(
                publication=requested_output.publication,
                state=RequestedOutputState.FAILED,
                error_code=ProgressErrorCode.OUTPUT_COMMIT_FAILED,
                output_committed=requested_output.output_committed,
                failure_artifact_committed=requested_output.failure_artifact_committed,
            )
        _finalize_requested_output(
            result.report,
            requested_output,
            output_path=output_file,
            quiet=False,
            collection=CollectionState.NOT_STARTED,
        )
    except (KeyboardInterrupt, asyncio.CancelledError):
        analysis = (
            _analysis_axis_state(None, publication)
            if publication is not None
            else AnalysisState.NOT_STARTED
        )
        publication_state = (
            _publication_axis_state(publication)
            if publication is not None
            and publication.manifest.publication_state is ReportPublicationState.COMPLETE
            else ProgressPublicationState.CANCELLED
        )
        _exit_cancelled(
            "Publication",
            JobTerminalStateV1(
                collection=CollectionState.NOT_STARTED,
                analysis=analysis,
                publication=publication_state,
                requested_output=RequestedOutputState.CANCELLED,
            ),
        )
    except Exception:
        # Never echo exception text: persistence/path failures may contain sensitive input.
        fallback = raw_free_publication_failure(
            attempt_id="unavailable",
            error_code=PublicationFailureCode.REPORT_PERSISTENCE_FAILED,
            retryable=True,
        )
        requested_output = _commit_publication_output(
            fallback,
            reporter=reporter,
            output_path=output_file,
        )
        _finalize_requested_output(
            None,
            requested_output,
            output_path=output_file,
            quiet=False,
            collection=CollectionState.NOT_STARTED,
        )


@main.command()
@click.pass_context
@click.argument("urls", nargs=-1, required=True)
@click.option(
    "--config",
    "config_file",
    type=click.Path(exists=True),
    help="Load YAML/JSON configuration file",
)
@click.option(
    "--scope", "-s",
    multiple=True,
    help="Allowed domain patterns (e.g., *.example.com)",
)
@click.option(
    "--cookie", "-c",
    multiple=True,
    help="Session cookies (name=value)",
)
@click.option(
    "--header", "-H",
    multiple=True,
    help="HTTP headers (name:value)",
)
@click.option(
    "--depth", "-d",
    default=3,
    help="Crawl depth (default: 3)",
)
@click.option(
    "--rate-limit", "-r",
    default=1.0,
    help="Rate limit in seconds (default: 1.0)",
)
@click.option(
    "--no-headless",
    is_flag=True,
    help="Disable headless browser",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    help="Output file path",
)
@click.option(
    "--format", "-f",
    type=click.Choice(["json", "html", "sarif"]),
    default="html",
    help="Output format; html renders the self-contained dashboard (default: html)",
)
@click.option(
    "--locale",
    callback=_normalize_locale_option,
    default=None,
    help="Dashboard locale: en, ko, auto, or a matching language tag",
)
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Verbose output",
)
@click.option(
    "--debug",
    is_flag=True,
    help="Enable detailed debug output and internal logging",
)
@click.option(
    "--quiet", "-q",
    is_flag=True,
    help="Quiet mode (minimal output)",
)
@click.option(
    "--no-banner",
    is_flag=True,
    help="Suppress the startup banner",
)
@click.option(
    "--wordlist", "-w",
    type=click.Choice(["all", "endpoints", "paths", "params", "domains", "dirs"]),
    help="Generate fuzzing wordlist (mode: all, endpoints, paths, params, domains, dirs)",
)
@click.option(
    "--api-map",
    is_flag=True,
    help="Generate API map reconstruction",
)
@click.option(
    "--headers-file",
    type=click.Path(exists=True),
    help="Load HTTP headers from file (txt 'Name: Value' or JSON)",
)
@click.option(
    "--bearer-token",
    help="Bearer token for Authorization header",
)
@click.option(
    "--basic-auth",
    help="Basic auth credentials (user:password)",
)
@click.option(
    "--user-agent",
    help="Custom User-Agent string",
)
@click.option(
    "--cookies-file",
    type=click.Path(exists=True),
    help="Import cookies from file (JSON, Netscape, header string)",
)
@click.option(
    "--cookies-from",
    type=click.Choice(["chrome", "firefox", "edge", "chromium"]),
    help="Import cookies from browser",
)
@click.option(
    "--resume",
    is_flag=True,
    help="Reuse the latest stored report for the selected job id when available",
)
@click.option(
    "--job-id",
    help="Explicit job id for cache persistence and resume",
)
@click.option(
    "--rules-file",
    type=click.Path(exists=True),
    help="Load custom regex rules from JSON/YAML",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["info", "low", "medium", "high", "critical"], case_sensitive=False),
    help="Exit with code 2 if any finding is at or above this severity (CI gate)",
)
@click.option(
    "--allow-private-ips",
    is_flag=True,
    default=False,
    help="Allow scanning targets that resolve to private/internal IPs (RFC1918/CGNAT/ULA) "
         "for AUTHORIZED internal testing. Loopback/cloud-metadata stay blocked. Default: off.",
)
@click.option(
    "--chains",
    is_flag=True,
    default=False,
    help="After the findings, print unified DOM/stored-XSS ATTACK CHAINS "
         "(sink indicator + confirmed dataflow + upload correlation grouped per sink).",
)
@click.option(
    "--first-party-only",
    "first_party_only",
    is_flag=True,
    default=False,
    help="Hide findings in third-party library files (jquery, swiper, bootstrap, ...) from the "
         "CONSOLE view for a cleaner triage. The saved report still contains everything, tagged "
         "with `third_party_file`. Vendor findings are always labelled [3p:<lib>]; this only hides them.",
)
def scan(
    ctx: click.Context,
    urls: tuple[str],
    config_file: str | None,
    scope: tuple[str],
    cookie: tuple[str],
    header: tuple[str],
    depth: int,
    rate_limit: float,
    no_headless: bool,
    output: str | None,
    format: str,
    locale: str | None,
    verbose: bool,
    debug: bool,
    quiet: bool,
    no_banner: bool,
    wordlist: str | None,
    api_map: bool,
    headers_file: str | None,
    bearer_token: str | None,
    basic_auth: str | None,
    user_agent: str | None,
    cookies_file: str | None,
    cookies_from: str | None,
    resume: bool,
    job_id: str | None,
    rules_file: str | None,
    fail_on: str | None,
    allow_private_ips: bool,
    chains: bool,
    first_party_only: bool,
) -> None:
    """Scan URLs for JavaScript security findings.

    Examples:

        bundleInspector scan https://example.com

        bundleInspector scan https://example.com --scope "*.example.com"

        bundleInspector scan https://example.com -c "session=abc123" -o report.json
    """
    base_config = _load_cli_config(config_file)
    effective_quiet = _resolve_base_flag(ctx, base_config, "quiet", quiet)

    # Import cookies from file or browser
    imported_cookies = _import_cookies(cookies_file, cookies_from, effective_quiet, target_urls=list(urls))

    # Import headers from file
    imported_headers = _load_headers_file(headers_file) if headers_file else {}

    # Build config
    config = _build_config(
        ctx=ctx,
        urls=list(urls),
        scope_domains=list(scope),
        cookies=list(cookie),
        headers=list(header),
        depth=depth,
        rate_limit=rate_limit,
        headless=not no_headless,
        output_format=format,
        output_file=output,
        verbose=verbose,
        debug=debug,
        quiet=quiet,
        extra_cookies=imported_cookies,
        extra_headers=imported_headers,
        bearer_token=bearer_token,
        basic_auth=basic_auth,
        user_agent=user_agent,
        base_config=base_config,
        resume=resume,
        job_id=job_id,
        rules_file=rules_file,
        allow_private_ips=allow_private_ips,
        locale=locale,
    )

    quiet = config.quiet
    verbose = config.verbose
    debug = config.log_level == LogLevel.DEBUG
    format = config.output.format.value
    output = str(config.output.output_file) if config.output.output_file else None
    _configure_cli_logging(debug=debug, verbose=verbose, quiet=quiet)

    if not quiet and not no_banner:
        print_banner()
    if not quiet:
        _print_runtime_context(
            mode="Remote scan",
            target_count=len(urls),
            config=config,
            debug=debug,
        )

    # Display configured headers in verbose mode
    if (verbose or debug) and not quiet:
        _display_auth_info(config, console)

    # Run scan
    report: Report | None = None
    requested_output: _RequestedOutputResult | None = None
    try:
        report = asyncio.run(_run_scan(list(urls), config, quiet, verbose=verbose, debug=debug))

        reporter = _build_reporter(config)
        output_path = _resolve_output_path(
            config=config,
            explicit_output=output,
            default_basename="bundleInspector_report",
        )

        requested_output = _publish_requested_report(
            report,
            reporter=reporter,
            config=config,
            output_path=output_path,
        )
        if _terminal_state(report, requested_output.publication, requested_output.state).outcome not in {
            JobOutcome.SUCCESS,
            JobOutcome.SUCCESS_PARTIAL,
        }:
            _finalize_requested_output(
                report,
                requested_output,
                output_path=output_path,
                quiet=quiet,
            )

        try:
            if wordlist:
                _generate_wordlist(report, wordlist, output_path, quiet)
            if api_map:
                _generate_api_map(report, output_path, quiet)
        except Exception:
            requested_output = _RequestedOutputResult(
                publication=requested_output.publication,
                state=RequestedOutputState.FAILED,
                error_code=ProgressErrorCode.OUTPUT_COMMIT_FAILED,
                output_committed=requested_output.output_committed,
                failure_artifact_committed=requested_output.failure_artifact_committed,
            )

        _finalize_requested_output(
            report,
            requested_output,
            output_path=output_path,
            quiet=quiet,
            show_summary=True,
            show_chains=chains,
            first_party_only=first_party_only,
        )

        # CI gate: exit non-zero if findings meet the severity threshold.
        _apply_fail_on_gate(report, fail_on)

    except (KeyboardInterrupt, asyncio.CancelledError) as exc:
        if isinstance(exc, _PipelineCancelled):
            cancelled = exc.state
        elif report is not None and requested_output is not None:
            cancelled = _terminal_state(
                report,
                requested_output.publication,
                RequestedOutputState.CANCELLED,
            )
        else:
            cancelled = JobTerminalStateV1(
                collection=CollectionState.CANCELLED,
                analysis=AnalysisState.NOT_STARTED,
                publication=ProgressPublicationState.NOT_STARTED,
                requested_output=RequestedOutputState.CANCELLED,
            )
        _exit_cancelled("Scan", cancelled)
    except Exception:
        if report is not None and requested_output is not None:
            failed = _terminal_state(
                report,
                requested_output.publication,
                RequestedOutputState.FAILED,
            )
        else:
            failed = JobTerminalStateV1(
                collection=CollectionState.FAILED,
                analysis=AnalysisState.NOT_STARTED,
                publication=ProgressPublicationState.NOT_STARTED,
                requested_output=RequestedOutputState.NOT_REQUESTED,
            )
        _exit_operational_failure("scan", failed)


async def _run_scan(
    urls: list[str],
    config: Config,
    quiet: bool,
    *,
    verbose: bool = False,
    debug: bool = False,
) -> Report:
    """Run the scan with progress display."""
    if quiet:
        finder = BundleInspector(config)
        try:
            return await finder.scan(urls)
        except asyncio.CancelledError:
            raise _PipelineCancelled(
                JobTerminalStateV1(
                    collection=CollectionState.CANCELLED,
                    analysis=AnalysisState.NOT_STARTED,
                    publication=ProgressPublicationState.NOT_STARTED,
                    requested_output=RequestedOutputState.CANCELLED,
                )
            ) from None

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.fields[stage_label]}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TextColumn("{task.fields[detail]}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(
            "scan",
            total=100,
            stage_label="Prepare",
            detail="queueing pipeline",
        )

        stage_weights = {
            PipelineStage.CRAWL: 10,
            PipelineStage.DOWNLOAD: 20,
            PipelineStage.NORMALIZE: 10,
            PipelineStage.PARSE: 15,
            PipelineStage.ANALYZE: 30,
            PipelineStage.CORRELATE: 5,
            PipelineStage.CLASSIFY: 5,
            PipelineStage.REPORT: 5,
        }
        stage_order = [
            PipelineStage.CRAWL,
            PipelineStage.DOWNLOAD,
            PipelineStage.NORMALIZE,
            PipelineStage.PARSE,
            PipelineStage.ANALYZE,
            PipelineStage.CORRELATE,
            PipelineStage.CLASSIFY,
            PipelineStage.REPORT,
        ]
        stage_started_at: dict[PipelineStage, float] = {}
        stage_runtime_detail: dict[PipelineStage, str] = {}
        stage_counts: dict[PipelineStage, tuple[int, int]] = {}
        last_debug_detail: dict[PipelineStage, str] = {}
        active_stage = PipelineStage.INIT

        def _emit(message: str) -> None:
            progress.console.print(message)

        def _compose_detail(stage: PipelineStage, default: str = "starting") -> str:
            runtime_detail = stage_runtime_detail.get(stage, default)
            counts = stage_counts.get(stage)
            if not counts:
                return runtime_detail

            completed, total = counts
            count_detail = f"{completed}/{total}" if total else f"{completed} items"
            if runtime_detail and runtime_detail != "starting":
                return f"{count_detail} | {runtime_detail}"
            return count_detail

        def on_stage_start(stage: PipelineStage) -> None:
            nonlocal active_stage
            active_stage = stage
            label = _stage_label(stage)
            stage_started_at[stage] = perf_counter()
            stage_runtime_detail[stage] = "starting"
            stage_counts.pop(stage, None)
            progress.update(task, stage_label=label, detail=_compose_detail(stage))
            if verbose or debug:
                _emit(f"[cyan]→ {label}[/cyan]")

        def on_stage_complete(stage: PipelineStage, stage_progress: StageProgress) -> None:
            label = _stage_label(stage)
            duration = perf_counter() - stage_started_at.get(stage, perf_counter())
            completed = stage_progress.completed + stage_progress.failed
            terminal_event = _stage_terminal_event(stage, stage_progress)
            logger.info(
                "pipeline_stage_terminal",
                schema_version=1,
                **terminal_event.to_payload(),
            )
            stage_counts[stage] = (completed, stage_progress.total)
            stage_runtime_detail.pop(stage, None)
            last_debug_detail.pop(stage, None)
            terminal_label = terminal_event.state.value
            detail = (
                f"{completed}/{stage_progress.total} {terminal_label}"
                if stage_progress.total
                else terminal_label
            )
            progress.update(task, stage_label=label, detail=detail)
            terminal_color = (
                "yellow"
                if terminal_event.state is StageTerminalState.PARTIAL
                else "green"
            )
            if debug:
                _emit(
                    f"[{terminal_color}]✓ {label}[/{terminal_color}] "
                    f"{completed}/{stage_progress.total or completed} "
                    f"(failed={stage_progress.failed}, {duration:.2f}s)"
                )
            elif verbose:
                _emit(f"[{terminal_color}]✓ {label}[/{terminal_color}] {detail}")

        def on_progress(stage: PipelineStage, completed: int, total: int) -> None:
            stage_counts[stage] = (completed, total)
            base = 0
            for ordered_stage in stage_order:
                if ordered_stage == stage:
                    break
                base += stage_weights.get(ordered_stage, 0)

            stage_progress = (completed / max(total, 1)) * stage_weights.get(stage, 0)
            detail = f"{completed}/{total}" if total else f"{completed} items"
            progress.update(
                task,
                completed=base + stage_progress,
                stage_label=_stage_label(stage),
                detail=_compose_detail(stage, default=detail),
            )

        def on_stage_detail(stage: PipelineStage, detail: str) -> None:
            safe_detail = _raw_free_stage_detail(detail)
            stage_runtime_detail[stage] = safe_detail
            progress.update(
                task,
                stage_label=_stage_label(stage),
                detail=_compose_detail(stage, default=safe_detail),
            )
            if debug and last_debug_detail.get(stage) != safe_detail:
                last_debug_detail[stage] = safe_detail
                _emit(f"[dim]{_stage_label(stage)}[/dim] {safe_detail}")

        def on_resume(report: Report) -> None:
            progress.update(
                task,
                completed=100,
                stage_label="Resume",
                detail="reused stored report",
            )
            _emit(
                f"[yellow]Resumed stored report[/yellow] "
                f"(job={config.job_id or report.job_id or 'auto'})"
            )

        finder = BundleInspector(
            config=config,
            on_stage_start=on_stage_start,
            on_stage_complete=on_stage_complete,
            on_progress=on_progress,
            on_stage_detail=on_stage_detail,
            on_resume=on_resume,
        )
        try:
            report = await finder.scan(urls)
        except asyncio.CancelledError:
            collection_active = active_stage in {
                PipelineStage.INIT,
                PipelineStage.CRAWL,
                PipelineStage.DOWNLOAD,
            }
            raise _PipelineCancelled(
                JobTerminalStateV1(
                    collection=(
                        CollectionState.CANCELLED
                        if collection_active
                        else CollectionState.COMPLETE
                    ),
                    analysis=(
                        AnalysisState.NOT_STARTED
                        if collection_active
                        else AnalysisState.CANCELLED
                    ),
                    publication=(
                        ProgressPublicationState.CANCELLED
                        if active_stage is PipelineStage.REPORT
                        else ProgressPublicationState.NOT_STARTED
                    ),
                    requested_output=RequestedOutputState.CANCELLED,
                )
            ) from None
        progress.update(
            task,
            completed=100,
            stage_label="Publishing",
            detail="awaiting requested output commit",
        )
        return report


def _prepare_publication_for_output(
    report: Report,
    config: Config,
) -> PublicationResultV1:
    """Return only a typed admitted view for the production renderer path."""
    current = publication_result_for(report)
    if isinstance(current, (PublicationDegradedViewV1, PublicationFailureViewV1)):
        return current

    visible_chars = config.rules.secret_visible_chars
    include_raw_assets = config.output.include_raw_content
    if (
        isinstance(current, SanitizedReportSnapshotV1)
        and current.matches_profile(
            visible_chars=visible_chars,
            include_raw_assets=include_raw_assets,
        )
    ):
        admitted_report = current.report_copy()
        finalize_report_for_output(admitted_report)
        admitted_report = _apply_output_filters(admitted_report, config)
        return current.project(admitted_report)

    # Compatibility admission for pre-WP-LSR-01 reports and non-default output profiles. This
    # adapter is intentionally outside every renderer and still produces a nominal snapshot.
    candidate = report.model_copy(deep=True)
    candidate._publication_attempt_v1 = None
    candidate._publication_result_v1 = None
    finalize_report_for_output(candidate)
    candidate = _apply_output_filters(candidate, config)
    try:
        return sanitize_report_snapshot(
            candidate,
            visible_chars=visible_chars,
            include_raw_assets=include_raw_assets,
        )
    except Exception as exc:
        return fail_publication_attempt(
            report,
            phase=PublicationPhase.SANITIZING,
            exc=exc,
        )


def _publish_requested_report(
    report: Report,
    *,
    reporter: BaseReporter,
    config: Config,
    output_path: Path,
) -> _RequestedOutputResult:
    """Prepare publication once, then commit a typed requested-output result."""
    publication = _prepare_publication_for_output(report, config)
    return _commit_publication_output(
        publication,
        reporter=reporter,
        output_path=output_path,
    )


def _commit_publication_output(
    publication: PublicationResultV1,
    *,
    reporter: BaseReporter,
    output_path: Path,
) -> _RequestedOutputResult:
    """Render and atomically commit without changing canonical publication authority."""
    failure_artifact = isinstance(
        publication,
        (PublicationDegradedViewV1, PublicationFailureViewV1),
    )

    try:
        content = reporter.generate_publication(publication)
    except Exception:
        if failure_artifact:
            return _RequestedOutputResult(
                publication=publication,
                state=RequestedOutputState.FAILED,
                error_code=ProgressErrorCode.OUTPUT_RENDER_FAILED,
            )
        fallback = raw_free_publication_failure(
            attempt_id=publication.manifest.attempt_id,
            error_code=PublicationFailureCode.OUTPUT_RENDER_FAILED,
            retryable=True,
            analysis_state=publication.manifest.analysis_state,
            phase=PublicationPhase.RENDERING,
            asset_count=publication.manifest.asset_count,
            finding_count=publication.manifest.finding_count,
        )
        try:
            content = reporter.generate_publication(fallback)
        except Exception:
            return _RequestedOutputResult(
                publication=publication,
                state=RequestedOutputState.FAILED,
                error_code=ProgressErrorCode.OUTPUT_RENDER_FAILED,
            )
        try:
            atomic_publish_text(output_path, content)
        except Exception:
            return _RequestedOutputResult(
                publication=publication,
                state=RequestedOutputState.FAILED,
                error_code=ProgressErrorCode.OUTPUT_COMMIT_FAILED,
            )
        return _RequestedOutputResult(
            publication=publication,
            state=RequestedOutputState.FAILURE_ARTIFACT,
            error_code=ProgressErrorCode.OUTPUT_RENDER_FAILED,
            output_committed=True,
            failure_artifact_committed=True,
        )

    try:
        atomic_publish_text(output_path, content)
    except Exception:
        return _RequestedOutputResult(
            publication=publication,
            state=RequestedOutputState.FAILED,
            error_code=ProgressErrorCode.OUTPUT_COMMIT_FAILED,
            failure_artifact_committed=False,
        )

    return _RequestedOutputResult(
        publication=publication,
        state=(
            RequestedOutputState.FAILURE_ARTIFACT
            if failure_artifact
            else RequestedOutputState.COMPLETE
        ),
        output_committed=True,
        failure_artifact_committed=failure_artifact,
    )


def _build_config(
    ctx: click.Context,
    urls: list[str],
    scope_domains: list[str],
    cookies: list[str],
    headers: list[str],
    depth: int,
    rate_limit: float,
    headless: bool,
    output_format: str,
    output_file: str | None,
    verbose: bool,
    debug: bool,
    quiet: bool,
    extra_cookies: dict[str, str] | None = None,
    extra_headers: dict[str, str] | None = None,
    bearer_token: str | None = None,
    basic_auth: str | None = None,
    user_agent: str | None = None,
    base_config: Config | None = None,
    resume: bool = False,
    job_id: str | None = None,
    rules_file: str | None = None,
    allow_private_ips: bool = False,
    locale: str | None = None,
) -> Config:
    """Build configuration from CLI options."""
    config = base_config.model_copy(deep=True) if base_config else Config()

    # Parse cookies
    cookie_dict = dict(config.auth.cookies)
    for c in cookies:
        if "=" in c:
            name, value = c.split("=", 1)
            cookie_dict[name.strip()] = value.strip()

    # Merge imported cookies (CLI -c flags take priority)
    if extra_cookies:
        merged = dict(extra_cookies)
        merged.update(cookie_dict)
        cookie_dict = merged

    # Parse headers from -H flags
    header_dict = dict(config.auth.headers)
    for h in headers:
        if ":" in h:
            name, value = h.split(":", 1)
            header_dict[name.strip()] = value.strip()

    # Merge headers from --headers-file (CLI -H flags take priority)
    if extra_headers:
        merged = dict(extra_headers)
        merged.update(header_dict)
        header_dict = merged

    # Parse --basic-auth "user:password"
    basic_auth_tuple = None
    if basic_auth:
        if ":" in basic_auth:
            user, password = basic_auth.split(":", 1)
            basic_auth_tuple = (user, password)
        else:
            raise click.BadParameter(
                "Format must be 'user:password'",
                param_hint="'--basic-auth'",
            )

    if _param_supplied(ctx, "scope"):
        config.scope.allowed_domains = list(scope_domains)
    if allow_private_ips:  # opt-in flag; only ever turns the allowance ON
        config.scope.allow_private_ips = True
    if _param_supplied(ctx, "cookie") or extra_cookies:
        config.auth.cookies = cookie_dict
    if _param_supplied(ctx, "header") or extra_headers:
        config.auth.headers = header_dict
    if _param_supplied(ctx, "depth"):
        config.crawler.max_depth = depth
    if _param_supplied(ctx, "rate_limit"):
        config.crawler.rate_limit = rate_limit
    if _param_supplied(ctx, "no_headless"):
        config.crawler.use_headless = headless
    if _param_supplied(ctx, "format"):
        config.output.format = OutputFormat(output_format)
    if _param_supplied(ctx, "locale") and locale is not None:
        config.output.locale = cast(
            Literal["en", "ko", "auto"], normalize_output_locale(locale)
        )
    if _param_supplied(ctx, "output"):
        config.output.output_file = Path(output_file) if output_file else None
    if _param_supplied(ctx, "verbose"):
        config.verbose = verbose
    if _param_supplied(ctx, "debug") and debug:
        config.log_level = LogLevel.DEBUG
        config.verbose = True
        config.quiet = False
    if _param_supplied(ctx, "quiet"):
        config.quiet = quiet
    if _param_supplied(ctx, "bearer_token"):
        config.auth.bearer_token = bearer_token
    if _param_supplied(ctx, "basic_auth"):
        config.auth.basic_auth = basic_auth_tuple
    if _param_supplied(ctx, "user_agent") and user_agent:
        config.crawler.user_agent = user_agent
    if _param_supplied(ctx, "resume"):
        config.resume = resume
    if _param_supplied(ctx, "job_id"):
        config.job_id = job_id
    if _param_supplied(ctx, "rules_file") and rules_file:
        config.rules.custom_rules_file = Path(rules_file)

    # Add scope from URLs
    for url in urls:
        config.scope.add_seed_domain(url)

    return config


def _build_local_config(
    ctx: click.Context,
    recursive: bool,
    include_json: bool,
    output_format: str,
    output_file: str | None,
    verbose: bool,
    debug: bool,
    quiet: bool,
    base_config: Config | None = None,
    resume: bool = False,
    job_id: str | None = None,
    rules_file: str | None = None,
    locale: str | None = None,
) -> Config:
    """Build local-analysis configuration from CLI options."""
    config = base_config.model_copy(deep=True) if base_config else Config()

    if _param_supplied(ctx, "format"):
        config.output.format = OutputFormat(output_format)
    if _param_supplied(ctx, "locale") and locale is not None:
        config.output.locale = cast(
            Literal["en", "ko", "auto"], normalize_output_locale(locale)
        )
    if _param_supplied(ctx, "output"):
        config.output.output_file = Path(output_file) if output_file else None
    if _param_supplied(ctx, "verbose"):
        config.verbose = verbose
    if _param_supplied(ctx, "debug") and debug:
        config.log_level = LogLevel.DEBUG
        config.verbose = True
        config.quiet = False
    if _param_supplied(ctx, "quiet"):
        config.quiet = quiet
    if _param_supplied(ctx, "resume"):
        config.resume = resume
    if _param_supplied(ctx, "job_id"):
        config.job_id = job_id
    if _param_supplied(ctx, "rules_file") and rules_file:
        config.rules.custom_rules_file = Path(rules_file)

    return config


def _param_supplied(ctx: click.Context, name: str) -> bool:
    """Check whether a click parameter was explicitly supplied on the CLI."""
    return ctx.get_parameter_source(name) == ParameterSource.COMMANDLINE


def _resolve_base_flag(
    ctx: click.Context,
    base_config: Config | None,
    name: str,
    value: bool,
) -> bool:
    """Resolve a boolean CLI flag against an optional base config."""
    if _param_supplied(ctx, name) or not base_config:
        return value
    return bool(getattr(base_config, name))


def _load_cli_config(config_file: str | None) -> Config | None:
    """Load a CLI configuration file when provided."""
    if not config_file:
        return None
    return Config.from_file(Path(config_file))


def _build_reporter(config: Config) -> BaseReporter:
    """Build a reporter from the effective output configuration."""
    report_format = config.output.format.value
    if report_format == "html":
        # The `html` format renders the self-contained enterprise dashboard.
        return DashboardReporter(
            mask_secrets=config.rules.mask_secrets,
            secret_visible_chars=config.rules.secret_visible_chars,
            locale=config.output.locale,
        )
    if report_format == "sarif":
        return SARIFReporter(
            mask_secrets=config.rules.mask_secrets,
            secret_visible_chars=config.rules.secret_visible_chars,
        )
    return JSONReporter(
        include_raw=config.output.include_raw_content,
        mask_secrets=config.rules.mask_secrets,
        secret_visible_chars=config.rules.secret_visible_chars,
    )


def _resolve_output_path(
    config: Config,
    explicit_output: str | None,
    default_basename: str,
) -> Path:
    """Resolve the final report output path from CLI/config defaults."""
    if explicit_output:
        return Path(explicit_output)

    if config.output.output_file:
        return Path(config.output.output_file)

    fmt = config.output.format.value
    filename = f"{default_basename}.{fmt}"
    if config.output.output_dir:
        return Path(config.output.output_dir) / filename
    return Path(filename)


def _print_summary(
    report: Report,
    show_chains: bool = False,
    first_party_only: bool = False,
) -> None:
    """Print scan summary."""
    console.print()

    def _is_noise(f: Finding) -> bool:
        return finding_is_noise(f)

    all_findings = list(report.findings or [])
    noise_n = sum(1 for f in all_findings if _is_noise(f))
    first_party_n = len(all_findings) - noise_n

    # --- Scan Summary panel: target, files, findings split, severity (one compact block) ---
    # Split severity by first-party vs demoted so the counts match the (noise-demoted) findings
    # list -- otherwise a demoted vendor CRITICAL is counted but never shown.
    _SEVDEF = (("critical", "CRIT", "red"), ("high", "HIGH", "yellow"), ("medium", "MED", "cyan"),
               ("low", "LOW", "green"), ("info", "INFO", "white"))
    fp_sev: dict = {}
    noise_sev: dict = {}
    for f in all_findings:
        s = f.severity.value if f.severity else "info"
        bucket = noise_sev if _is_noise(f) else fp_sev
        bucket[s] = bucket.get(s, 0) + 1

    def _sev_cells(counts: dict, dim: bool = False) -> list:
        cells = []
        for k, lbl, clr in _SEVDEF:
            n = counts.get(k, 0)
            if n:
                cells.append(f"[dim]{n} {lbl}[/dim]" if dim else f"[{clr}]{n} {lbl}[/{clr}]")
        return cells
    targets = list(getattr(report, "seed_urls", []) or [])
    target = escape(targets[0] + (f"  (+{len(targets) - 1} more)" if len(targets) > 1 else "")) \
        if targets else "local files"

    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan", justify="right")
    grid.add_column()
    grid.add_row("Target", target)
    grid.add_row("JS files", f"{report.summary.total_js_files} analyzed"
                             f"    [dim]|[/dim]    Duration {report.duration_seconds:.1f}s")
    fl = f"[bold]{report.summary.total_findings}[/bold] total"
    if noise_n:
        fl += (f"    [dim]|[/dim]    {first_party_n} first-party"
               f"    [dim]|[/dim]    [dim]{noise_n} demoted (noise)[/dim]")
    grid.add_row("Findings", fl)
    fp_cells = _sev_cells(fp_sev)
    if fp_cells:
        suffix = "   [dim](first-party)[/dim]" if noise_n else ""
        grid.add_row("Severity", "   ".join(fp_cells) + suffix)
    noise_cells = _sev_cells(noise_sev, dim=True)
    if noise_cells:
        grid.add_row("[dim]demoted[/dim]", "   ".join(noise_cells) + "   [dim](vendor / likely-FP)[/dim]")
    console.print(Panel(grid, title="[bold]Scan Summary[/bold]", border_style="blue",
                        box=box.ROUNDED, expand=False, padding=(0, 1)))

    # No JS analyzed is almost always a fixable block/scope/network issue -- surface remedies.
    if report.summary.total_js_files == 0:
        console.print(
            "\n[yellow]No JS files were analyzed.[/yellow] Common causes & recommended options:\n"
            "  - seed blocked by SSRF (resolves to an internal IP): if this is an AUTHORIZED "
            "internal/dev target, re-run with [cyan]--allow-private-ips[/cyan]\n"
            "  - target out of scope: widen [cyan]--scope \"*.your-domain\"[/cyan]\n"
            "  - JS is injected at runtime: use a headless profile "
            "(needs [cyan]playwright install chromium[/cyan])\n"
            "  [dim](see the warnings above -- each carries a `hint=` with the exact reason)[/dim]"
        )
        return

    # --- Findings table: risk-ranked, de-duplicated, noise dimmed at the bottom ---
    if all_findings:
        console.print()
        if first_party_only:
            shown = [f for f in all_findings if not _is_noise(f)]
            hidden_noise = len(all_findings) - len(shown)
        else:
            shown = list(all_findings)
            hidden_noise = 0
        shown.sort(
            key=lambda f: (
                1 if _is_noise(f) else 0,
                -finding_effective_risk_score(f),
            )
        )

        limit = 20 if len(shown) > 20 else len(shown)
        scope = "first-party only" if first_party_only else "highest risk first"
        cap = f"    [dim]showing {limit} of {len(shown)}[/dim]" if len(shown) > limit else ""
        console.print(f"[bold]Findings[/bold]  [dim]— {scope}[/dim]{cap}")

        ftable = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold",
                       expand=False, pad_edge=False, padding=(0, 1))
        ftable.add_column("#", justify="right", style="dim", no_wrap=True)
        ftable.add_column("Risk", no_wrap=True)
        ftable.add_column("Type", no_wrap=True, style="dim")
        ftable.add_column("Finding", no_wrap=True, overflow="ellipsis", max_width=54)
        ftable.add_column("Location", no_wrap=True, style="cyan")
        for i, f in enumerate(shown[:limit], 1):
            risk, typ, cell, loc = _finding_row(f)
            ftable.add_row(str(i), risk, typ, cell, loc, style="dim" if _is_noise(f) else None)
        console.print(ftable)

        if len(shown) > limit:
            console.print(f"  [dim]… and {len(shown) - limit} more (full inventory in the saved report)[/dim]")
        if hidden_noise:
            console.print(f"  [dim](+{hidden_noise} vendor / likely-FP hidden by --first-party-only; kept in the report)[/dim]")
        elif noise_n and not first_party_only:
            console.print(f"  [dim]{noise_n} vendor/likely-FP finding(s) demoted to the bottom — --first-party-only to hide[/dim]")

    # --- Download surfaces: file-serving endpoints + their specific test (traversal/IDOR/SSRF) ---
    try:
        surfaces = [(f, d) for f, d in download_surfaces(report)
                    if not (first_party_only and _is_noise(f))]
    except Exception:
        surfaces = []
    if surfaces:
        n_conf = sum(1 for _, d in surfaces if d.get("certainty") == "confirmed")
        n_poss = len(surfaces) - n_conf
        console.print()
        console.print(f"[bold magenta]Download Surfaces[/bold magenta]  "
                      f"[dim]— {n_conf} confirmed ● · {n_poss} possible ○ "
                      f"(path-traversal / file-IDOR / SSRF; ○ = verify the response is a file)[/dim]")
        dtable = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold",
                       expand=False, pad_edge=False, padding=(0, 1))
        dtable.add_column("Risk", no_wrap=True)
        dtable.add_column("Endpoint", no_wrap=True, overflow="ellipsis", max_width=40, style="cyan")
        dtable.add_column("Param(s)", no_wrap=True, overflow="ellipsis", max_width=24)
        dtable.add_column("What to test", overflow="ellipsis", max_width=38, style="dim")
        _HINT = {"path_traversal": "../../etc/passwd, ..%2f, absolute path",
                 "ssrf": "internal host / 169.254.169.254",
                 "file_idor": "enumerate / swap the file id",
                 "forced_browsing": "reach it without login",
                 "authz_review": "verify server-side authz",
                 "file_download_review": "verify it serves a file, then IDOR/traversal"}
        for f, d in surfaces[:15]:
            confirmed = d.get("certainty") == "confirmed"
            clr = _SEV_COLOR.get(d.get("risk_severity", "low"), "white")
            mark = "●" if confirmed else "[dim]○[/dim]"
            risk = f"{mark} [{clr}]{risk_label(d['primary_risk'])}[/{clr}]" if confirmed \
                else f"{mark} [dim]{risk_label(d['primary_risk'])}[/dim]"
            ep = escape(f.extracted_value or "?")
            params = escape(", ".join(p for ps in d.get("params", {}).values() for p in ps) or "—")
            dtable.add_row(risk, ep, params, _HINT.get(d["primary_risk"], ""),
                           style=None if confirmed else "dim")
        console.print(dtable)
        if len(surfaces) > 15:
            console.print(f"  [dim]… and {len(surfaces) - 15} more download surface(s)[/dim]")

    if show_chains:
        try:
            from bundleInspector.reporter.chain_view import build_chains, render_chains
            chains = build_chains(report, first_party_only=first_party_only)
            if chains:
                console.print(render_chains(chains), markup=False)
            else:
                console.print("\n[dim]No DOM/stored-XSS attack chains (sink+flow+upload) found.[/dim]")
        except Exception as e:  # a presentation-layer error must never fail the scan
            logger.warning("chain_view_error", error=str(e))


_SEV_COLOR = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "green", "info": "white"}
_SEV_ABBR = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}


def _finding_row(finding: Finding) -> tuple[str, str, str, str]:
    """Structured, de-duplicated cells for the findings table: (risk, type, finding, location).

    Kills the old `title :: value` redundancy (value is shown only when it adds information beyond
    the title), marks confirmed flows with a check, and tags vendor / likely-FP noise. All dynamic
    text is markup-escaped so a finding value can't inject console markup."""
    tier = finding_effective_risk_tier(finding) or "P?"
    sev = finding_effective_severity(finding)
    clr = _SEV_COLOR.get(sev, "white")
    risk = f"[{clr}]{tier} {_SEV_ABBR.get(sev, sev.upper())}[/{clr}]"
    typ = finding.category.value.upper() if finding.category else "?"
    ev = finding.evidence
    base = ev.file_url.rsplit("/", 1)[-1] if ev and ev.file_url else "?"
    loc = escape(f"{base}:{ev.line if ev else 0}")

    title = escape((finding.title or "").replace(" -> ", " → "))
    value = escape((finding.masked_value or finding.extracted_value or "").replace(" -> ", " → "))
    cell = title
    if value and value.lower() not in title.lower():   # only append value when it adds info
        cell = f"{title}  [dim]· {value if len(value) <= 32 else value[:31] + '…'}[/dim]"

    md = finding.metadata if isinstance(finding.metadata, dict) else {}
    dl = md.get("download_surface")
    if isinstance(dl, dict):                        # file-download surface -- high-value
        if dl.get("certainty") == "confirmed":
            cell += f"  [magenta]▾ download: {escape(risk_label(dl.get('primary_risk', '')))}[/magenta]"
        else:
            cell += "  [dim magenta]▾ download? verify[/dim magenta]"
    if md.get("confirmed"):
        cell = f"[green]✓[/green] {cell}"           # confirmed dataflow -- the crown jewels
    elif md.get("third_party_file"):
        cell += f"  [dim]‹3p:{escape(str(md['third_party_file']))}›[/dim]"
    elif md.get("likely_fp"):
        cell += "  [dim]‹likely-FP›[/dim]"
    return risk, typ, cell, loc


def _format_cli_finding_line(finding: Finding) -> str:
    """Render a concise one-line finding summary for terminal output."""
    tier = finding_effective_risk_tier(finding) or "?"
    sev = finding_effective_severity(finding).upper()
    cat = finding.category.value.upper() if finding.category else "?"
    location = finding.evidence.file_url.rsplit("/", 1)[-1] if finding.evidence and finding.evidence.file_url else "?"
    line = finding.evidence.line if finding.evidence else 0
    value = finding.masked_value or finding.extracted_value or ""
    if len(value) > 48:
        value = value[:45] + "..."
    summary = f"[{tier}] [{sev}] [{cat}] {finding.title}"
    if value:
        summary += f" :: {value}"
    summary += f" @ {location}:{line}"

    # Non-destructive noise cue: findings in third-party library files are likely framework-
    # internal (possible noise/FP), so they are labelled and sorted to the bottom, never dropped.
    md = finding.metadata if isinstance(finding.metadata, dict) else {}
    vendor = md.get("third_party_file")
    if vendor:
        summary += f"  [dim][3p:{vendor} — likely library noise/FP, verify][/dim]"
    elif md.get("likely_fp"):
        # first-party likely-FP (e.g. PEM marker w/o body, jQuery-object append): label the reason
        summary += f"  [dim][likely FP: {md.get('fp_reason', 'low signal')}][/dim]"

    matched_text = ""
    if isinstance(finding.metadata, dict):
        matched_text = str(finding.metadata.get("matched_text") or "")
    if matched_text and matched_text != finding.extracted_value:
        compact = matched_text.strip().replace("\n", " ")
        if len(compact) > 36:
            compact = compact[:33] + "..."
        summary += f" (match: {compact})"
    return summary


@main.command()
@click.pass_context
@click.argument("paths", nargs=-1, required=True)
@click.option(
    "--config",
    "config_file",
    type=click.Path(exists=True),
    help="Load YAML/JSON configuration file",
)
@click.option(
    "--recursive/--no-recursive", "-r",
    default=True,
    help="Recursively scan directories (default: True)",
)
@click.option(
    "--include-json",
    is_flag=True,
    help="Include JSON files in analysis",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    help="Output file path",
)
@click.option(
    "--format", "-f",
    type=click.Choice(["json", "html", "sarif"]),
    default="html",
    help="Output format; html renders the self-contained dashboard (default: html)",
)
@click.option(
    "--locale",
    callback=_normalize_locale_option,
    default=None,
    help="Dashboard locale: en, ko, auto, or a matching language tag",
)
@click.option(
    "--verbose", "-v",
    is_flag=True,
    help="Verbose output",
)
@click.option(
    "--debug",
    is_flag=True,
    help="Enable detailed debug output and internal logging",
)
@click.option(
    "--quiet", "-q",
    is_flag=True,
    help="Quiet mode (minimal output)",
)
@click.option(
    "--no-banner",
    is_flag=True,
    help="Suppress the startup banner",
)
@click.option(
    "--wordlist", "-w",
    type=click.Choice(["all", "endpoints", "paths", "params", "domains", "dirs"]),
    help="Generate fuzzing wordlist (mode: all, endpoints, paths, params, domains, dirs)",
)
@click.option(
    "--api-map",
    is_flag=True,
    help="Generate API map reconstruction",
)
@click.option(
    "--resume",
    is_flag=True,
    help="Reuse the latest stored report for the selected job id when available",
)
@click.option(
    "--job-id",
    help="Explicit job id for cache persistence and resume",
)
@click.option(
    "--rules-file",
    type=click.Path(exists=True),
    help="Load custom regex rules from JSON/YAML",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["info", "low", "medium", "high", "critical"], case_sensitive=False),
    help="Exit with code 2 if any finding is at or above this severity (CI gate)",
)
@click.option(
    "--chains",
    is_flag=True,
    default=False,
    help="After the findings, print unified DOM/stored-XSS ATTACK CHAINS "
         "(sink indicator + confirmed dataflow + upload correlation grouped per sink).",
)
@click.option(
    "--first-party-only",
    "first_party_only",
    is_flag=True,
    default=False,
    help="Hide findings in third-party library files (jquery, swiper, bootstrap, ...) from the "
         "CONSOLE view for a cleaner triage. The saved report still contains everything, tagged "
         "with `third_party_file`. Vendor findings are always labelled [3p:<lib>]; this only hides them.",
)
def analyze(
    ctx: click.Context,
    paths: tuple[str],
    config_file: str | None,
    recursive: bool,
    include_json: bool,
    output: str | None,
    format: str,
    locale: str | None,
    verbose: bool,
    debug: bool,
    quiet: bool,
    no_banner: bool,
    wordlist: str | None,
    api_map: bool,
    resume: bool,
    job_id: str | None,
    rules_file: str | None,
    fail_on: str | None,
    chains: bool,
    first_party_only: bool,
) -> None:
    """Analyze local JavaScript files (no network traffic).

    Supports files, directories, and glob patterns.

    Examples:

        bundleInspector analyze ./dist/bundle.js

        bundleInspector analyze ./src --recursive

        bundleInspector analyze ./dist/*.js ./vendor/*.js

        bundleInspector analyze C:/projects/myapp/static/js/
    """
    base_config = _load_cli_config(config_file)
    config = _build_local_config(
        ctx=ctx,
        recursive=recursive,
        include_json=include_json,
        output_format=format,
        output_file=output,
        verbose=verbose,
        debug=debug,
        quiet=quiet,
        base_config=base_config,
        resume=resume,
        job_id=job_id,
        rules_file=rules_file,
        locale=locale,
    )

    quiet = config.quiet
    verbose = config.verbose
    debug = config.log_level == LogLevel.DEBUG
    format = config.output.format.value
    output = str(config.output.output_file) if config.output.output_file else None
    _configure_cli_logging(debug=debug, verbose=verbose, quiet=quiet)

    if not quiet and not no_banner:
        print_banner()
    if not quiet:
        _print_runtime_context(
            mode="Local analysis",
            target_count=len(paths),
            config=config,
            debug=debug,
            extra_fields={
                "recursive": str(recursive).lower(),
                "include_json": str(include_json).lower(),
            },
        )

    report: Report | None = None
    requested_output: _RequestedOutputResult | None = None
    try:
        report = asyncio.run(_run_local_analysis(
            paths=list(paths),
            recursive=recursive,
            include_json=include_json,
            verbose=verbose,
            debug=debug,
            quiet=quiet,
            config=config,
        ))

        reporter = _build_reporter(config)
        output_path = _resolve_output_path(
            config=config,
            explicit_output=output,
            default_basename="bundleInspector_local_report",
        )

        requested_output = _publish_requested_report(
            report,
            reporter=reporter,
            config=config,
            output_path=output_path,
        )
        if _terminal_state(report, requested_output.publication, requested_output.state).outcome not in {
            JobOutcome.SUCCESS,
            JobOutcome.SUCCESS_PARTIAL,
        }:
            _finalize_requested_output(
                report,
                requested_output,
                output_path=output_path,
                quiet=quiet,
            )

        try:
            if wordlist:
                _generate_wordlist(report, wordlist, output_path, quiet)
            if api_map:
                _generate_api_map(report, output_path, quiet)
        except Exception:
            requested_output = _RequestedOutputResult(
                publication=requested_output.publication,
                state=RequestedOutputState.FAILED,
                error_code=ProgressErrorCode.OUTPUT_COMMIT_FAILED,
                output_committed=requested_output.output_committed,
                failure_artifact_committed=requested_output.failure_artifact_committed,
            )

        _finalize_requested_output(
            report,
            requested_output,
            output_path=output_path,
            quiet=quiet,
            show_summary=True,
            show_chains=chains,
            first_party_only=first_party_only,
        )

        # CI gate: exit non-zero if findings meet the severity threshold.
        _apply_fail_on_gate(report, fail_on)

    except (KeyboardInterrupt, asyncio.CancelledError) as exc:
        if isinstance(exc, _PipelineCancelled):
            cancelled = exc.state
        elif report is not None and requested_output is not None:
            cancelled = _terminal_state(
                report,
                requested_output.publication,
                RequestedOutputState.CANCELLED,
            )
        else:
            cancelled = JobTerminalStateV1(
                collection=CollectionState.CANCELLED,
                analysis=AnalysisState.CANCELLED,
                publication=ProgressPublicationState.NOT_STARTED,
                requested_output=RequestedOutputState.CANCELLED,
            )
        _exit_cancelled("Analysis", cancelled)
    except Exception:
        if report is not None and requested_output is not None:
            failed = _terminal_state(
                report,
                requested_output.publication,
                RequestedOutputState.FAILED,
            )
        else:
            failed = JobTerminalStateV1(
                collection=CollectionState.FAILED,
                analysis=AnalysisState.FAILED,
                publication=ProgressPublicationState.NOT_STARTED,
                requested_output=RequestedOutputState.NOT_REQUESTED,
            )
        _exit_operational_failure("analysis", failed)


def _prepare_local_job_storage(
    cache_dir: Path,
    job_id: str,
    *,
    create: bool,
) -> tuple[JobRepository, Path | None, bool]:
    """Validate a local job before constructing any mutating storage object.

    The boolean is true only for repository-owned jobs visible to the `local` MCP principal.
    Existing ownerless caches retain private legacy compatibility and are never adopted.
    """
    repository = JobRepository(cache_dir)
    job_root, owned = repository.prepare_job(
        job_id,
        "local",
        create=create,
        allow_legacy=True,
    )
    if job_root is not None and not owned:
        logger.warning("legacy_job_owner_missing", job_id=job_id)
    return repository, job_root, owned


async def _run_local_analysis(
    paths: list[str],
    recursive: bool,
    include_json: bool,
    verbose: bool,
    quiet: bool,
    debug: bool = False,
    config: Config | None = None,
) -> Report:
    """Run local file analysis with progress tracking."""
    import uuid
    from datetime import datetime, timezone

    from bundleInspector.classifier.risk_model import RiskClassifier
    from bundleInspector.correlator.graph import Correlator
    from bundleInspector.normalizer.beautify import Beautifier, NormalizationLevel
    from bundleInspector.normalizer.line_mapping import LineMapper
    from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver
    from bundleInspector.parser.ir_builder import IRBuilder
    from bundleInspector.parser.js_parser import JSParser
    from bundleInspector.rules.base import AnalysisContext
    from bundleInspector.storage.artifact_store import ArtifactStore
    from bundleInspector.storage.finding_store import FindingStore
    from bundleInspector.storage.models import (
        AnalysisCompleteness,
        CompletenessIssue,
        CompletenessStatus,
        PipelineCheckpoint,
        Report,
        ReportSummary,
    )

    start_time = datetime.now(timezone.utc)
    analysis_config = config or Config()
    analysis_config.ensure_dirs()
    analysis_config.job_id = analysis_config.job_id or str(uuid.uuid4())
    local_job_id = analysis_config.job_id
    if local_job_id is None:  # Defensive narrowing for externally supplied Config subclasses.
        raise ValueError("local analysis job_id is unavailable")
    resume_signature = build_local_resume_signature(
        analysis_config,
        recursive=recursive,
        include_json=include_json,
        input_paths=list(paths),  # DQ-C05: fold input file content into the signature
    )

    if analysis_config.resume and analysis_config.job_id:
        resumed = await _try_resume_local_report(
            analysis_config.cache_dir,
            analysis_config.job_id,
            paths=paths,
            config=analysis_config,
            recursive=recursive,
            include_json=include_json,
        )
        if resumed is not None:
            if not quiet:
                console.print(f"[yellow]Resumed stored report[/yellow] (job={analysis_config.job_id})")
            return resumed

    artifact_store = None
    finding_store = None
    storage_owned: bool | None = None

    def _open_local_stores(cache_dir: Path) -> tuple[ArtifactStore, FindingStore, bool]:
        _, job_root, owned = _prepare_local_job_storage(
            cache_dir,
            analysis_config.job_id or "",
            create=True,
        )
        if job_root is None:
            raise JobAccessError("local job storage is unavailable")
        return ArtifactStore(job_root / "artifacts"), FindingStore(job_root), owned

    try:
        artifact_store, finding_store, storage_owned = _open_local_stores(
            analysis_config.cache_dir
        )
    except (AtomicCommitError, JobAccessError, UnsafePathError, ValueError):
        raise
    except PermissionError:
        fallback_cache_dir = Path.cwd() / ".bundleInspector" / "cache"
        fallback_cache_dir.mkdir(parents=True, exist_ok=True)
        analysis_config.cache_dir = fallback_cache_dir
        try:
            artifact_store, finding_store, storage_owned = _open_local_stores(
                analysis_config.cache_dir
            )
        except (AtomicCommitError, JobAccessError, UnsafePathError, ValueError):
            raise
        except Exception as e:
            logger.warning("local_storage_init_error", error=str(e))
    except Exception as e:
        logger.warning("local_storage_init_error", error=str(e))

    local_stage_order = ["", "collect", "normalize", "parse", "analyze"]
    checkpoint_snapshot: PipelineCheckpoint | None = None
    retry_barriers: set[str] = set()
    completeness_issues: list[CompletenessIssue] = []
    rehydrated_issue_keys: set[tuple[str, str, str]] = set()

    def _asset_key(asset: JSAsset) -> str:
        """Stable per-local-source key; content hashes are not unique analysis identities."""
        return asset.id

    def _add_issue(
        code: str,
        stage: str,
        message: str,
        *,
        retryable: bool,
        affected_count: int = 1,
        details: dict[str, Any] | None = None,
    ) -> None:
        key = (code, stage, message)
        for issue in completeness_issues:
            if (issue.code, issue.stage, issue.message) == key:
                if key in rehydrated_issue_keys:
                    # A resumed partial stage may observe the same issue again. The checkpoint
                    # count already includes it, so consume that first replay instead of doubling.
                    rehydrated_issue_keys.remove(key)
                    issue.affected_count = max(issue.affected_count, affected_count)
                    issue.retryable = issue.retryable or retryable
                    if not issue.details and details:
                        issue.details = dict(details)
                    return
                issue.affected_count += affected_count
                return
        completeness_issues.append(CompletenessIssue(
            code=code,
            stage=stage,
            message=message,
            retryable=retryable,
            affected_count=affected_count,
            details=details or {},
        ))

    def _promote_analysis_events(events: object) -> list[dict[str, Any]]:
        if not isinstance(events, list):
            return []
        normalized = [dict(event) for event in events if isinstance(event, dict)]
        normalized.sort(
            key=lambda event: json.dumps(
                event,
                sort_keys=True,
                default=str,
                separators=(",", ":"),
            )
        )
        for event in normalized:
            component = str(event.get("component", "rule"))
            reason = str(event.get("reason", "analysis_cap"))
            if component == "asset_enrichment":
                code = "finding_enrichment_failed"
                message = "Finding source metadata could not be fully enriched"
            elif component == "intermediate_representation":
                code = "ir_truncated"
                message = "Intermediate representation was truncated by an analysis cap"
            elif component.startswith("custom_rule"):
                code = "custom_rule_analysis_incomplete"
                message = f"Rule analysis was incomplete ({component}: {reason})"
            elif component.startswith("virtual_source"):
                code = "virtual_source_analysis_incomplete"
                message = f"Rule analysis was incomplete ({component}: {reason})"
            else:
                code = "rule_analysis_incomplete"
                message = f"Rule analysis was incomplete ({component}: {reason})"
            _add_issue(
                code,
                "analyze",
                message,
                retryable=False,
                details=event,
            )
        return normalized

    def _completeness() -> AnalysisCompleteness:
        return AnalysisCompleteness(
            status=(CompletenessStatus.PARTIAL if completeness_issues else CompletenessStatus.COMPLETE),
            issues=list(completeness_issues),
        )

    def _checkpoint_stage(stage: str) -> str:
        candidates = [stage, *retry_barriers]
        return min(candidates, key=local_stage_order.index)

    async def _store_asset(asset: JSAsset, *, stage: str) -> bool:
        if not artifact_store:
            return True
        try:
            await artifact_store.store_js(asset.content, asset.url)
            if asset.sourcemap_content:
                asset.sourcemap_hash = await artifact_store.store_sourcemap(
                    asset.sourcemap_content,
                    asset.content_hash,
                )
            await artifact_store.store_asset_meta(asset)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("local_asset_store_error", url=asset.url[:100], error=str(e))
            _add_issue(
                "asset_persistence_failed",
                stage,
                f"Artifact persistence failed for {asset.url}",
                retryable=True,
            )
            return False
        return True

    async def _store_ast(asset: JSAsset, ast: dict[str, Any]) -> bool:
        if not artifact_store:
            return True
        try:
            await artifact_store.store_ast(ast, asset.content_hash)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("local_ast_store_error", url=asset.url[:100], error=str(e))
            _add_issue(
                "ast_persistence_failed",
                "parse",
                f"AST persistence failed for {asset.url}",
                retryable=True,
            )
            return False
        return True

    async def _store_report(report: Report) -> bool:
        begin_publication_attempt(report)
        if not finding_store:
            fail_publication_attempt(
                report,
                phase=PublicationPhase.COMMITTING,
                error_code=PublicationFailureCode.REPORT_PERSISTENCE_UNAVAILABLE,
            )
            return False

        async def _store_finding(finding: Finding) -> AtomicCommitError | UnsafePathError | None:
            try:
                await finding_store.store_finding(finding)
            except (AtomicCommitError, UnsafePathError) as exc:
                return exc
            except Exception:
                logger.warning(
                    "local_finding_store_error",
                    finding_id=finding.id,
                    error_code="finding_persistence_failed",
                )
            return None

        finding_batch_size = 16
        for offset in range(0, len(report.findings), finding_batch_size):
            errors = await asyncio.gather(
                *(
                    _store_finding(finding)
                    for finding in report.findings[offset : offset + finding_batch_size]
                )
            )
            for error in errors:
                if error is not None:
                    failure = fail_publication_attempt(
                        report,
                        phase=PublicationPhase.COMMITTING,
                        exc=error,
                    )
                    logger.warning(
                        "local_report_store_error",
                        report_id=report.id,
                        error_code=failure.manifest.error_code.value,
                    )
                    return False
        try:
            await finding_store.store_report(report)
        except Exception as e:
            result = publication_result_for(report)
            if not isinstance(
                result,
                (PublicationDegradedViewV1, PublicationFailureViewV1),
            ):
                result = fail_publication_attempt(
                    report,
                    phase=PublicationPhase.COMMITTING,
                    exc=e,
                )
            logger.warning(
                "local_report_store_error",
                report_id=report.id,
                error_code=result.manifest.error_code.value,
            )
            return False
        result = publication_result_for(report)
        if not isinstance(result, SanitizedReportSnapshotV1):
            failure = fail_publication_attempt(
                report,
                phase=PublicationPhase.COMMITTING,
                error_code=PublicationFailureCode.REPORT_PERSISTENCE_FAILED,
            )
            logger.warning(
                "local_report_store_error",
                report_id=report.id,
                error_code=failure.manifest.error_code.value,
            )
            return False
        return True

    def _local_stage_at_least(stage: str, target: str) -> bool:
        try:
            return local_stage_order.index(stage) >= local_stage_order.index(target)
        except ValueError:
            return False

    async def _load_local_checkpoint() -> PipelineCheckpoint | None:
        nonlocal checkpoint_snapshot
        if not analysis_config.resume or not finding_store:
            return None
        try:
            checkpoint = await finding_store.get_checkpoint()
            if checkpoint is not None and checkpoint_matches_resume_signature(
                checkpoint,
                expected_job_id=local_job_id,
                seed_urls=paths,
                expected_signature=resume_signature,
            ):
                for stored_issue in checkpoint.completeness.issues:
                    restored = stored_issue.model_copy(deep=True)
                    key = (restored.code, restored.stage, restored.message)
                    existing = next(
                        (
                            issue
                            for issue in completeness_issues
                            if (issue.code, issue.stage, issue.message) == key
                        ),
                        None,
                    )
                    if existing is None:
                        completeness_issues.append(restored)
                    else:
                        existing.affected_count = max(
                            existing.affected_count,
                            restored.affected_count,
                        )
                        existing.retryable = existing.retryable or restored.retryable
                        if not existing.details:
                            existing.details = dict(restored.details)
                    rehydrated_issue_keys.add(key)
                checkpoint_snapshot = checkpoint
                return checkpoint
            return None
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("local_checkpoint_load_error", job_id=analysis_config.job_id, error=str(e))
            return None

    async def _store_local_checkpoint(
        stage: str,
        assets: list[JSAsset] | None = None,
        findings: list[Finding] | None = None,
        line_mappers_map: dict[str, Any] | None = None,
        stage_state: dict[str, Any] | None = None,
    ) -> bool:
        nonlocal checkpoint_snapshot
        if not finding_store:
            return False
        previous = checkpoint_snapshot
        merged_state = dict(previous.stage_state) if previous else {}
        merged_state.update(stage_state or {})
        if assets is not None:
            merged_state["local_asset_metadata"] = [
                asset.model_dump(
                    mode="json",
                    exclude={"content", "sourcemap_content"},
                    exclude_computed_fields=True,
                )
                for asset in assets
            ]
        checkpoint = PipelineCheckpoint(
            job_id=analysis_config.job_id or "",
            seed_urls=paths,
            stage=_checkpoint_stage(stage),
            asset_hashes=(
                [asset.content_hash for asset in assets if asset.content_hash]
                if assets is not None
                else list(previous.asset_hashes) if previous else []
            ),
            line_mappers={
                content_hash: mapper.to_dict()
                for content_hash, mapper in line_mappers_map.items()
            } if line_mappers_map is not None else dict(previous.line_mappers) if previous else {},
            findings=(list(findings) if findings is not None else list(previous.findings) if previous else []),
            stage_state=build_stage_state_with_resume_signature(
                merged_state,
                resume_signature,
            ),
            completeness=_completeness(),
        )
        await finding_store.store_checkpoint(checkpoint)
        checkpoint_snapshot = checkpoint
        return True

    async def _publish_scheduled_checkpoint(
        schedule: DurableCheckpointSchedule,
        stage: str,
        *,
        assets: list[JSAsset],
        findings: list[Finding] | None = None,
        line_mappers_map: dict[str, Any] | None = None,
        stage_state: dict[str, Any] | None = None,
        force: bool = False,
    ) -> bool:
        if not force and not schedule.publication_due:
            return False
        stored = await _store_local_checkpoint(
            stage,
            assets=assets,
            findings=findings,
            line_mappers_map=line_mappers_map,
            stage_state=stage_state,
        )
        if stored and schedule.has_unpublished_progress:
            schedule.acknowledge()
        return stored

    def _observe_checkpoint(schedule: DurableCheckpointSchedule) -> bool:
        if not finding_store:
            return False
        return schedule.observe()

    async def _restore_assets_from_checkpoint(
        checkpoint: PipelineCheckpoint,
    ) -> list[JSAsset] | None:
        restored_assets: list[JSAsset] = []
        if not artifact_store:
            return None
        metadata = checkpoint.stage_state.get("local_asset_metadata")
        candidates: list[JSAsset | None]
        if isinstance(metadata, list):
            if (
                len(metadata) != len(checkpoint.asset_hashes)
                or any(not isinstance(item, dict) for item in metadata)
            ):
                return None
            try:
                candidates = [JSAsset.model_validate(item) for item in metadata]
            except (TypeError, ValueError):
                return None
        else:
            # Compatibility with checkpoints written earlier in the same schema generation.
            try:
                candidates = [
                    await artifact_store.get_asset_meta(content_hash)
                    for content_hash in checkpoint.asset_hashes
                ]
            except (AtomicCommitError, UnsafePathError):
                raise
            except Exception:
                return None
        normalize_complete_keys = set(
            checkpoint.stage_state.get("normalize_complete_assets", [])
        )
        legacy_normalized_hashes = set(
            checkpoint.stage_state.get("normalize_complete_hashes", [])
        )
        normalize_stage_complete = _local_stage_at_least(
            checkpoint.stage,
            "normalize",
        )
        for asset in candidates:
            if not asset:
                return None
            normalized_is_authoritative = (
                normalize_stage_complete
                or _asset_key(asset) in normalize_complete_keys
                or asset.content_hash in legacy_normalized_hashes
            )
            storage_hash = (
                asset.normalized_hash or asset.content_hash
                if normalized_is_authoritative
                else asset.content_hash
            )
            try:
                content = await artifact_store.get_js(storage_hash)
            except (AtomicCommitError, UnsafePathError):
                raise
            except Exception:
                return None
            if content is None:
                return None
            asset.content = content
            asset.size = len(content)
            if not normalized_is_authoritative:
                # Artifact metadata can be newer than the authenticated marker. Replaying an
                # uncommitted suffix always starts from the original content-addressed bytes.
                asset.normalized_hash = None
                asset.ast_hash = None
                asset.parse_success = False
                asset.parser_used = None
            if asset.sourcemap_hash:
                try:
                    asset.sourcemap_content = await artifact_store.get_sourcemap(
                        asset.content_hash,
                        asset.sourcemap_hash,
                    )
                except (AtomicCommitError, UnsafePathError):
                    raise
                except Exception:
                    return None
                if asset.sourcemap_content is None:
                    return None
            restored_assets.append(asset)
        return restored_assets

    async def _restore_irs_from_assets(
        assets: list[JSAsset],
        allowed_asset_keys: set[str] | None = None,
    ) -> list[Any]:
        irs: list[Any] = []
        if not artifact_store:
            return irs
        for asset in assets:
            if allowed_asset_keys is not None and _asset_key(asset) not in allowed_asset_keys:
                continue
            if not asset.ast_hash:
                continue
            ast = await artifact_store.get_ast(asset.content_hash, asset.ast_hash)
            if not ast:
                continue
            irs.append(IRBuilder.from_parser_config(analysis_config.parser).build(ast, asset.url, asset.content_hash))
        return irs

    checkpoint = await _load_local_checkpoint()

    # Collect local files
    collector = LocalCollector(
        recursive=recursive,
        include_json=include_json,
        include_source_maps=analysis_config.parser.resolve_sourcemaps,
        max_file_size_mb=analysis_config.crawler.max_file_size / (1024 * 1024),
    )

    line_mappers = {}
    sourcemaps: dict[str, SourceMapInfo] = {}
    assets: list[JSAsset] | None = None
    collect_schedule = DurableCheckpointSchedule()
    collected_asset_keys: set[str] = set()
    if checkpoint and _local_stage_at_least(checkpoint.stage, "collect"):
        assets = await _restore_assets_from_checkpoint(checkpoint)
        if assets is None:
            logger.warning(
                "local_checkpoint_artifact_restore_failed",
                job_id=analysis_config.job_id,
            )
            checkpoint = None
            checkpoint_snapshot = None
            completeness_issues.clear()
            rehydrated_issue_keys.clear()
            retry_barriers.clear()
    if assets is None:
        assets = []
        local_paths: list[str | Path] = list(paths)
        collected_assets = collector.collect(local_paths)
        try:
            async for asset in collected_assets:
                assets.append(asset)
                if verbose and not quiet:
                    console.print(f"  Found: {asset.url}")
                if await _store_asset(asset, stage="collect"):
                    collected_asset_keys.add(_asset_key(asset))
                else:
                    retry_barriers.add("collect")
                _observe_checkpoint(collect_schedule)
                await _publish_scheduled_checkpoint(
                    collect_schedule,
                    "",
                    assets=assets,
                    stage_state={
                        "collect_complete_assets": sorted(collected_asset_keys),
                    },
                )
        finally:
            if isinstance(collected_assets, AsyncGenerator):
                await collected_assets.aclose()

    for diagnostic in collector.diagnostics:
        _add_issue(
            diagnostic.code,
            "collect",
            f"Local collection coverage degraded ({diagnostic.reason})",
            retryable=False,
            affected_count=diagnostic.affected_count,
        )

    if checkpoint is None or not _local_stage_at_least(checkpoint.stage, "collect"):
        await _publish_scheduled_checkpoint(
            collect_schedule,
            "collect",
            assets=assets,
            stage_state={
                "collect_complete_assets": sorted(collected_asset_keys),
            },
            force=True,
        )

    async def _parse_local_sourcemap(asset: JSAsset) -> None:
        if not analysis_config.parser.resolve_sourcemaps:
            return

        resolver = SourceMapResolver()
        source = decode_js_bytes(asset.content)
        sourcemap = None
        failure_reason: str | None = None
        if asset.sourcemap_content is not None:
            try:
                map_text = decode_js_bytes(asset.sourcemap_content)
                sourcemap = resolver.parse_content(
                    map_text,
                    url=asset.sourcemap_url,
                    is_inline=False,
                )
            except (UnicodeError, ValueError):
                failure_reason = "invalid_map_encoding"
        else:
            reference = resolver.find_sourcemap_url(source)
            if reference and reference.lower().startswith("data:"):
                sourcemap = await resolver.resolve(source, asset.url)
            elif reference:
                failure_reason = "local_external_map_unavailable"
            elif asset.has_sourcemap or asset.sourcemap_hash:
                failure_reason = "local_map_artifact_unavailable"

        if sourcemap is not None:
            asset.has_sourcemap = True
            asset.sourcemap_url = sourcemap.url or asset.sourcemap_url
            if asset.sourcemap_content is None and sourcemap.content is not None:
                asset.sourcemap_content = sourcemap.content.encode()
                asset.sourcemap_hash = hashlib.sha256(asset.sourcemap_content).hexdigest()
            sourcemaps[_asset_key(asset)] = sourcemap
            if sourcemap.diagnostics:
                _add_issue(
                    "sourcemap_mapping_truncated",
                    "normalize",
                    "A source map contained mappings beyond the decode budget",
                    retryable=False,
                    details={"diagnostics": sorted(set(sourcemap.diagnostics))},
                )
            return

        if failure_reason is None and resolver.last_diagnostic.status == "failed":
            failure_reason = resolver.last_diagnostic.reason or "malformed_sourcemap"
        if failure_reason is None:
            return
        summary = f"sourcemap:{failure_reason}"
        if summary not in asset.parse_errors:
            asset.parse_errors.append(summary)
        _add_issue(
            "sourcemap_resolution_failed",
            "normalize",
            f"A local source map could not be resolved ({failure_reason})",
            retryable=False,
        )

    for asset in assets:
        await _parse_local_sourcemap(asset)

    if not assets:
        if not quiet:
            console.print("[yellow]No JavaScript files found[/yellow]")
        return Report(
            seed_urls=paths,
            summary=ReportSummary(total_js_files=0, total_findings=0),
            completeness=_completeness(),
        )

    if not quiet:
        console.print(f"[green]Found {len(assets)} JavaScript files[/green]")

    # Set up optional progress display
    progress_bar = None
    task = None
    if not quiet:
        progress_bar = Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]{task.fields[stage_label]}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("{task.fields[detail]}"),
            TimeElapsedColumn(),
            console=console,
        )
        progress_bar.start()
        task = progress_bar.add_task(
            "local-analysis",
            total=100,
            stage_label="Collect",
            detail="discovered assets",
        )

    active_local_stage = "collect"

    def _announce_stage(label: str, detail: str = "") -> None:
        nonlocal active_local_stage
        active_local_stage = label.casefold()
        if verbose or debug:
            suffix = f" {detail}" if detail else ""
            console.print(f"[cyan]→ {label}[/cyan]{suffix}")

    def _complete_stage(label: str, detail: str = "") -> None:
        if verbose or debug:
            suffix = f" {detail}" if detail else ""
            console.print(f"[green]✓ {label}[/green]{suffix}")

    def _update(
        completed: float,
        stage_label: str | None = None,
        detail: str | None = None,
    ) -> None:
        if progress_bar is not None and task is not None:
            progress_bar.update(
                task,
                completed=completed,
                stage_label=stage_label or "",
                detail=detail or "",
            )

    try:
        # Normalize
        _announce_stage("Normalize", f"({len(assets)} assets)")
        _update(0, "Normalize", f"0/{len(assets)} assets")
        beautifier = Beautifier(level=NormalizationLevel.BEAUTIFY)
        if checkpoint and _local_stage_at_least(checkpoint.stage, "normalize"):
            line_mappers = {
                content_hash: LineMapper.from_dict(data)
                for content_hash, data in checkpoint.line_mappers.items()
            }
            _complete_stage("Normalize", "(restored from checkpoint)")
        else:
            checkpoint_state = checkpoint.stage_state if checkpoint else {}
            partial_normalized_keys = set(checkpoint_state.get("normalize_complete_assets", []))
            legacy_normalized_hashes = set(checkpoint_state.get("normalize_complete_hashes", []))
            partial_normalized_keys.update(
                _asset_key(asset)
                for asset in assets
                if asset.content_hash in legacy_normalized_hashes
            )
            if checkpoint and partial_normalized_keys:
                line_mappers = {
                    asset_key: LineMapper.from_dict(data)
                    for asset_key, data in checkpoint.line_mappers.items()
                }
            processed_normalized_keys = set(partial_normalized_keys)
            normalize_schedule = DurableCheckpointSchedule()
            for i, asset in enumerate(assets):
                asset_key = _asset_key(asset)
                if asset_key in processed_normalized_keys:
                    _update(10 + (i + 1) / len(assets) * 15, "Normalize", f"{i + 1}/{len(assets)} assets")
                    continue
                normalized = False
                try:
                    if analysis_config.parser.beautify:
                        original_hash = asset.content_hash or hashlib.sha256(asset.content).hexdigest()
                        content_str = decode_js_bytes(asset.content)
                        if asset.language_hint in {"jsx", "typescript", "tsx"}:
                            result = beautifier.beautify(
                                content_str,
                                level=NormalizationLevel.NONE,
                            )
                        elif (
                            analysis_config.parser.beautify_max_bytes > 0
                            and len(asset.content) > analysis_config.parser.beautify_max_bytes
                        ):
                            logger.info(
                                "beautify_skipped_large_asset",
                                url=asset.url[:160],
                                size_bytes=len(asset.content),
                                max_bytes=analysis_config.parser.beautify_max_bytes,
                            )
                            result = beautifier.beautify(content_str, level=NormalizationLevel.NONE)
                        else:
                            result = beautifier.beautify(content_str)
                        if result.success:
                            normalized_content = result.content.encode('utf-8')
                            asset.content = normalized_content
                            asset.size = len(normalized_content)
                            asset.content_hash = original_hash
                            asset.normalized_hash = hashlib.sha256(normalized_content).hexdigest()
                            line_mappers[asset_key] = result.line_mapper
                            normalized = True
                        else:
                            _add_issue(
                                "normalization_failed",
                                "normalize",
                                f"Normalization failed for {asset.url}",
                                retryable=True,
                            )
                    else:
                        normalized = True
                except Exception as e:
                    logger.warning("normalization_error", url=asset.url[:100], error=str(e))
                    _add_issue(
                        "normalization_exception",
                        "normalize",
                        f"Normalization failed for {asset.url}: {e}",
                        retryable=True,
                    )
                if not normalized:
                    retry_barriers.add("collect")
                persisted = await _store_asset(asset, stage="normalize")
                if normalized and persisted:
                    processed_normalized_keys.add(asset_key)
                else:
                    retry_barriers.add("collect")
                _observe_checkpoint(normalize_schedule)
                await _publish_scheduled_checkpoint(
                    normalize_schedule,
                    "collect",
                    assets=assets,
                    line_mappers_map=line_mappers,
                    stage_state={"normalize_complete_assets": sorted(processed_normalized_keys)},
                )
                _update(10 + (i + 1) / len(assets) * 15, "Normalize", f"{i + 1}/{len(assets)} assets")
            await _publish_scheduled_checkpoint(
                normalize_schedule,
                "normalize",
                assets=assets,
                line_mappers_map=line_mappers,
                stage_state={
                    "normalize_complete_assets": sorted(processed_normalized_keys),
                },
                force=True,
            )
            _complete_stage("Normalize", f"({len(assets)} assets)")

        # Parse
        _announce_stage("Parse", f"({len(assets)} assets)")
        _update(25, "Parse", f"0/{len(assets)} assets")
        parser = JSParser.from_parser_config(
            analysis_config.parser,
            temp_dir=analysis_config.temp_dir,
        )
        ir_builder = IRBuilder.from_parser_config(analysis_config.parser)
        if checkpoint and _local_stage_at_least(checkpoint.stage, "parse"):
            ir_list = await _restore_irs_from_assets(assets)
            _complete_stage("Parse", "(restored from checkpoint)")
        else:
            checkpoint_state = checkpoint.stage_state if checkpoint else {}
            partial_parse_keys = set(checkpoint_state.get("parse_complete_assets", []))
            legacy_parse_hashes = set(checkpoint_state.get("parse_complete_hashes", []))
            partial_parse_keys.update(
                _asset_key(asset)
                for asset in assets
                if asset.content_hash in legacy_parse_hashes
            )
            ir_list = (
                await _restore_irs_from_assets(assets, partial_parse_keys)
                if partial_parse_keys
                else []
            )
            processed_parse_keys = set(partial_parse_keys)
            parse_schedule = DurableCheckpointSchedule()
            for i, asset in enumerate(assets):
                asset_key = _asset_key(asset)
                if asset_key in processed_parse_keys and asset.ast_hash:
                    _update(25 + (i + 1) / len(assets) * 20, "Parse", f"{i + 1}/{len(assets)} assets")
                    continue
                parsed = False
                try:
                    content_str = decode_js_bytes(asset.content)
                    parse_result = parser.parse(
                        content_str,
                        language_hint=asset.language_hint,
                    )
                    asset.parser_used = parse_result.parser_used
                    if parse_result.success and parse_result.ast:
                        ir = ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
                        ir_list.append(ir)
                        asset.parse_success = True
                        # Preserve the degraded-parse detail (regex fallback / partial-esprima /
                        # string-cap notes) so the local path reports the same completeness signal as
                        # the canonical scan path (AssetAnalyzer.analyze_asset_standalone). A clean
                        # parse has parse_result.errors == [], so this is a no-op then (DQ-P06).
                        asset.parse_errors.extend(parse_result.errors)
                        # Surface IR-level truncation (AST depth / unique-identifier caps) so an
                        # incomplete analysis is not reported as a clean parse (DQ-C04).
                        if getattr(ir, "partial", False) and ir.errors:
                            asset.parse_errors.extend(ir.errors)
                        # Must match ArtifactStore.store_ast's key (canonical json.dumps),
                        # otherwise get_ast() on --resume never finds the file and every
                        # restored IR is dropped -> resumed report has 0 findings.
                        asset.ast_hash = hashlib.sha256(
                            json.dumps(parse_result.ast, separators=(",", ":"), sort_keys=True).encode()
                        ).hexdigest()[:16]
                        ast_persisted = await _store_ast(asset, parse_result.ast)
                        metadata_persisted = (
                            await _store_asset(asset, stage="parse")
                            if ast_persisted
                            else False
                        )
                        parsed = ast_persisted and metadata_persisted
                        if not parsed:
                            asset.ast_hash = None
                        if asset.parse_errors:
                            _add_issue(
                                "degraded_parse",
                                "parse",
                                f"Parser reported degraded coverage for {asset.url}",
                                retryable=False,
                                affected_count=len(asset.parse_errors),
                            )
                    else:
                        asset.parse_errors.extend(parse_result.errors)
                        _add_issue(
                            "parse_failed",
                            "parse",
                            f"Parsing failed for {asset.url}",
                            retryable=True,
                        )
                except Exception as e:
                    asset.parse_errors.append(str(e))
                    _add_issue(
                        "parse_exception",
                        "parse",
                        f"Parsing failed for {asset.url}: {e}",
                        retryable=True,
                    )
                if parsed:
                    processed_parse_keys.add(asset_key)
                else:
                    retry_barriers.add("normalize")
                _observe_checkpoint(parse_schedule)
                await _publish_scheduled_checkpoint(
                    parse_schedule,
                    "normalize",
                    assets=assets,
                    line_mappers_map=line_mappers,
                    stage_state={"parse_complete_assets": sorted(processed_parse_keys)},
                )
                _update(25 + (i + 1) / len(assets) * 20, "Parse", f"{i + 1}/{len(assets)} assets")
            await _publish_scheduled_checkpoint(
                parse_schedule,
                "parse",
                assets=assets,
                line_mappers_map=line_mappers,
                stage_state={
                    "parse_complete_assets": sorted(processed_parse_keys),
                },
                force=True,
            )
            _complete_stage("Parse", f"({len(ir_list)} IR objects)")

        # Analyze
        _announce_stage("Analyze", f"({len(ir_list)} IR objects)")
        _update(45, "Analyze", f"0/{max(len(ir_list), 1)} assets")
        analyzer = _build_analyzer(analysis_config)

        content_map = {}
        asset_by_identity = {
            (asset.content_hash, asset.url): asset
            for asset in assets
        }
        for asset in assets:
            content_map[asset.url] = decode_js_bytes(asset.content)

        if checkpoint and _local_stage_at_least(checkpoint.stage, "analyze"):
            findings = checkpoint.findings
            _complete_stage("Analyze", "(restored from checkpoint)")
        else:
            findings = list(checkpoint.findings) if checkpoint else []
            checkpoint_state = checkpoint.stage_state if checkpoint else {}
            analyzed_asset_keys = set(checkpoint_state.get("analyze_complete_assets", []))
            legacy_analyzed_hashes = set(checkpoint_state.get("analyze_complete_hashes", []))
            analyzed_asset_keys.update(
                _asset_key(asset)
                for asset in assets
                if asset.content_hash in legacy_analyzed_hashes
            )
            analyze_schedule = DurableCheckpointSchedule()
            for i, ir in enumerate(ir_list):
                analyzed_asset = asset_by_identity.get((ir.file_hash, ir.file_url))
                analyzed_asset_key = (
                    _asset_key(analyzed_asset)
                    if analyzed_asset is not None
                    else f"{ir.file_hash}:{ir.file_url}"
                )
                if analyzed_asset_key in analyzed_asset_keys:
                    _update(45 + (i + 1) / max(len(ir_list), 1) * 40, "Analyze", f"{i + 1}/{max(len(ir_list), 1)} assets")
                    continue
                file_findings = []
                analyzed = False
                try:
                    context = AnalysisContext(
                        file_url=ir.file_url,
                        file_hash=ir.file_hash,
                        source_content=content_map.get(ir.file_url, ""),
                        is_first_party=True,
                    )
                    # Unified analysis path: the SAME AssetAnalyzer the serial/parallel scan
                    # pipeline uses (analyze -> annotate -> line-map), so there is no
                    # local-vs-orchestrator drift. Enrichment failures degrade metadata but
                    # never drop findings (secured inside analyze_prebuilt_ir).
                    file_findings = analyzer.analyze_prebuilt_ir(
                        ir,
                        context,
                        line_mapper=(
                            line_mappers.get(analyzed_asset_key)
                            or line_mappers.get(ir.file_hash)
                        ),
                        sourcemap=sourcemaps.get(analyzed_asset_key),
                    )
                    asset_errors_added = False
                    for event in _promote_analysis_events(
                        context.metadata.get("analysis_incomplete", [])
                    ):
                        summary = _virtual_event_summary(event)
                        if (
                            analyzed_asset is not None
                            and summary
                            and summary not in analyzed_asset.parse_errors
                        ):
                            analyzed_asset.parse_errors.append(summary)
                            asset_errors_added = True
                    if analyzed_asset is not None and getattr(ir, "partial", False):
                        for error in getattr(ir, "errors", ()) or ():
                            if error not in analyzed_asset.parse_errors:
                                analyzed_asset.parse_errors.append(error)
                                asset_errors_added = True
                    if asset_errors_added:
                        _add_issue(
                            "asset_analysis_incomplete",
                            "analyze",
                            "A JavaScript asset was not fully analyzed",
                            retryable=False,
                        )
                    analyzed = True
                except Exception:
                    if verbose and not quiet:
                        console.print("[yellow]Analysis error: asset analysis failed[/yellow]")
                    else:
                        logger.warning("analysis_error", error_code="analysis_failed")
                    _add_issue(
                        "analysis_exception",
                        "analyze",
                        "A JavaScript asset could not be analyzed",
                        retryable=True,
                    )
                if analyzed:
                    findings.extend(file_findings)
                    analyzed_asset_keys.add(analyzed_asset_key)
                else:
                    retry_barriers.add("parse")
                _observe_checkpoint(analyze_schedule)
                await _publish_scheduled_checkpoint(
                    analyze_schedule,
                    "parse",
                    assets=assets,
                    findings=findings,
                    line_mappers_map=line_mappers,
                    stage_state={"analyze_complete_assets": sorted(analyzed_asset_keys)},
                )
                _update(45 + (i + 1) / max(len(ir_list), 1) * 40, "Analyze", f"{i + 1}/{max(len(ir_list), 1)} assets")
            await _publish_scheduled_checkpoint(
                analyze_schedule,
                "analyze",
                assets=assets,
                findings=findings,
                line_mappers_map=line_mappers,
                stage_state={
                    "analyze_complete_assets": sorted(analyzed_asset_keys),
                },
                force=True,
            )
            _complete_stage("Analyze", f"({len(findings)} findings)")

        # Correlate
        _announce_stage("Correlate")
        _update(85, "Correlate", f"{len(findings)} findings")
        correlator = Correlator()
        correlation_graph = correlator.correlate(findings)
        correlation_issue = correlation_graph_completeness_issue(correlation_graph)
        if correlation_issue is not None:
            _add_issue(
                correlation_issue.code,
                correlation_issue.stage,
                correlation_issue.message,
                retryable=correlation_issue.retryable,
                affected_count=correlation_issue.affected_count,
                details=dict(correlation_issue.details),
            )
        correlations = correlation_graph.to_correlations()
        clusters = correlation_graph.clusters
        _complete_stage("Correlate", f"({len(correlations)} edges)")

        # Classify
        _announce_stage("Classify", f"({len(findings)} findings)")
        _update(90, "Classify", f"0/{max(len(findings), 1)} findings")
        classifier = RiskClassifier()
        for i, finding in enumerate(findings):
            classifier.classify(finding, correlation_graph)
            _update(90 + (i + 1) / max(len(findings), 1) * 8, "Classify", f"{i + 1}/{max(len(findings), 1)} findings")
        _complete_stage("Classify", f"({len(findings)} findings)")

        # Build report
        _announce_stage("Report")
        _update(98, "Report", "assembling output")
        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        report_assets: list[JSAsset] = []
        for asset in assets:
            provenance_by_url = {
                item.url: item
                for item in asset.provenance
                if item.url
            }
            # Collection intentionally analyzes byte-identical local files once. Direct-file
            # reports still expose every input path; virtual component assets are excluded because
            # their provenance URL is the parent component rather than the virtual script URL.
            if len(provenance_by_url) > 1 and asset.url in provenance_by_url:
                for provenance_url in sorted(provenance_by_url):
                    provenance = provenance_by_url[provenance_url]
                    projected = asset.model_copy(deep=True)
                    projected.url = provenance_url
                    projected.id = (
                        f"local_{asset.content_hash[:12]}_"
                        f"{hashlib.sha256(provenance_url.encode()).hexdigest()[:16]}"
                    )
                    projected.initiator = provenance.initiator
                    projected.load_context = provenance.load_context
                    projected.provenance = [provenance]
                    report_assets.append(projected)
            else:
                report_assets.append(asset)

        report = Report(
            job_id=analysis_config.job_id,
            seed_urls=paths,
            config=embed_report_resume_signature(
                {
                    **analysis_config.to_report_dict(),
                    "mode": "local_analysis",
                    "paths": paths,
                    "recursive": recursive,
                    "include_json": include_json,
                },
                resume_signature,
            ),
            assets=report_assets,
            findings=findings,
            correlations=correlations,
            clusters=clusters,
            duration_seconds=duration,
            completed_at=end_time,
            completeness=_completeness(),
        )
        mark_runtime_observation(
            report,
            state="not_collected",
            observed_request_count=0,
            reason_code="analysis_mode_local",
        )
        mark_correlation_quality(report, correlation_graph)
        finalize_report(report)
        report.compute_summary()
        if storage_owned is False:
            mark_report_presentation_only(
                report,
                reason="mcp_publication_unavailable",
            )
            await _store_report(report)
        elif storage_owned is not True:
            fail_publication_attempt(
                report,
                phase=PublicationPhase.COMMITTING,
                error_code=PublicationFailureCode.REPORT_PERSISTENCE_UNAVAILABLE,
            )
            mark_report_presentation_only(report, reason="persistence_failed")
        elif not await _store_report(report):
            mark_report_presentation_only(report, reason="persistence_failed")
        report.compute_summary()

        _complete_stage("Report", f"({report.summary.total_findings} findings)")
        _update(100, "Publishing", "awaiting requested output commit")
        return report

    except asyncio.CancelledError:
        raise _PipelineCancelled(
            JobTerminalStateV1(
                collection=CollectionState.COMPLETE,
                analysis=AnalysisState.CANCELLED,
                publication=(
                    ProgressPublicationState.CANCELLED
                    if active_local_stage == "report"
                    else ProgressPublicationState.NOT_STARTED
                ),
                requested_output=RequestedOutputState.CANCELLED,
            )
        ) from None
    finally:
        if progress_bar is not None:
            progress_bar.stop()


async def _try_resume_local_report(
    cache_dir: Path,
    job_id: str,
    *,
    paths: list[str],
    config: Config,
    recursive: bool,
    include_json: bool,
) -> Report | None:
    """Resume local analysis from the latest stored report when available."""
    try:
        repository, job_root, owned = _prepare_local_job_storage(
            cache_dir,
            job_id,
            create=False,
        )
        if job_root is None:
            return None
        if owned:
            report = await repository.get_report(job_id, "local")
        else:
            # Explicitly private compatibility: no owner is created, so MCP cannot enumerate it.
            from bundleInspector.storage.finding_store import FindingStore

            report = await FindingStore(job_root).get_latest_report()
        expected_signature = build_local_resume_signature(
            config,
            recursive=recursive,
            include_json=include_json,
            input_paths=list(paths),  # DQ-C05: same content-aware signature as the write path
        )
        if report is None or not report_matches_resume_signature(
            report,
            expected_job_id=job_id,
            seed_urls=paths,
            expected_signature=expected_signature,
        ):
            return None
        if not owned:
            mark_report_presentation_only(
                report,
                reason="mcp_publication_unavailable",
            )
            report.compute_summary()
            return report

        repaired = False
        if runtime_observation_marker(report) is None:
            mark_runtime_observation(
                report,
                state="not_collected",
                observed_request_count=0,
                reason_code="analysis_mode_local",
            )
            repaired = True
        if correlation_quality_marker(report) is None:
            ensure_correlation_quality_marker(report)
            repaired = True
        if not is_canonical_report(report):
            finalize_report(report)
            repaired = True
        if repaired:
            from bundleInspector.storage.finding_store import FindingStore

            report.compute_summary()
            try:
                await FindingStore(job_root).store_report(report)
            except (AtomicCommitError, UnsafePathError):
                raise
            except Exception as e:
                logger.warning(
                    "local_resume_report_store_error",
                    job_id=job_id,
                    report_id=report.id,
                    error=str(e),
                )
                mark_report_presentation_only(report, reason="persistence_failed")
                report.compute_summary()
        return report
    except (AtomicCommitError, JobAccessError, UnsafePathError):
        raise
    except Exception as e:
        logger.warning("local_resume_report_load_error", job_id=job_id, error=str(e))
        return None


@main.command()
@click.argument("report_file", type=click.Path(exists=True))
@click.option(
    "--format", "-f",
    type=click.Choice(["json", "html"]),
    default="html",
    help="Output format; html renders the self-contained dashboard",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    help="Output file path",
)
@click.option(
    "--locale",
    callback=_normalize_locale_option,
    default=None,
    help="Dashboard locale: en, ko, auto, or a matching language tag",
)
def convert(report_file: str, format: str, output: str | None, locale: str | None) -> None:
    """Convert report between formats.

    Example:

        bundleInspector convert report.json --format html -o report.html
    """
    report = _load_report_for_convert(report_file)

    # Re-apply the presentation-layer noise annotation so a converted report gets the same
    # vendor/likely-FP demotion as a fresh scan (non-destructive; nothing is dropped).
    # Conversion reads an external JSON/HTML projection, not trusted persisted report state.
    # Discard any embedded join context and never mint an unstable in-memory dashboard/MCP identity:
    # external JSON/HTML is not FindingStore-authenticated trusted state.
    finalize_report(report, provision_join_context=False)

    # Generate output. The `html` format renders the self-contained enterprise dashboard.
    reporter: BaseReporter
    if format == "html":
        configured_locale: object = None
        if isinstance(report.config, dict):
            configured_output = report.config.get("output")
            if isinstance(configured_output, dict):
                configured_locale = configured_output.get("locale")
        try:
            report_locale = normalize_output_locale(configured_locale)
        except ValueError:
            report_locale = "en"
        reporter = DashboardReporter(locale=locale or report_locale)
    else:
        reporter = JSONReporter()

    output_path = Path(output) if output else Path(f"report.{format}")
    content = reporter.generate(report)
    atomic_publish_text(output_path, content)

    console.print(f"[green]Converted to: {output_path}[/green]")


@main.command()
def version() -> None:
    """Show version information."""
    console.print(f"BundleInspector version {__version__}")


def _load_report_for_convert(report_file: str) -> Report:
    """Load a report from JSON or from BundleInspector-generated HTML."""
    content = Path(report_file).read_text(encoding="utf-8-sig")  # tolerate a BOM
    return _parse_report_content_for_convert(content)


def _parse_report_content_for_convert(content: str) -> Report:
    """Parse report content from JSON or from embedded HTML report data."""
    import json

    from bundleInspector.storage.models import Report

    stripped = content.lstrip()

    if stripped.startswith("{"):
        data = json.loads(content)
        return Report.model_validate(data)

    # Locate the embedded report JSON with str.find (linear) rather than a lazy `(.*?)</script>`
    # regex, which is O(n^2) on content with many marker prefixes but no closing tag. Same semantics:
    # the first marker paired with the next </script>.
    _marker = '<script id="bundleInspector-report-data" type="application/json">'
    _start = content.find(_marker)
    _end = content.find("</script>", _start + len(_marker)) if _start != -1 else -1
    if _start == -1 or _end == -1:
        raise click.ClickException(
            "HTML report does not contain embedded report data. "
            "Only BundleInspector-generated HTML reports can be converted back to JSON."
        )

    try:
        data = json.loads(content[_start + len(_marker):_end])
    except json.JSONDecodeError as exc:
        raise click.ClickException(f"Embedded report data is invalid JSON: {exc}") from exc

    return Report.model_validate(data)


def _load_headers_file(path: str) -> dict[str, str]:
    """Load HTTP headers from a file.

    Supports two formats:
    - JSON: {"Name": "Value", ...}
    - Text: One 'Name: Value' per line (# comments allowed)
    """
    import json as _json

    content = Path(path).read_text(encoding="utf-8-sig")  # tolerate a Windows-authored BOM

    # Try JSON first
    stripped = content.strip()
    if stripped.startswith("{"):
        try:
            data = _json.loads(stripped)
            if not isinstance(data, dict):
                raise click.BadParameter(
                    "JSON headers file must contain an object",
                    param_hint="'--headers-file'",
                )
            return {str(k): str(v) for k, v in data.items()}
        except _json.JSONDecodeError as e:
            raise click.BadParameter(
                f"Invalid JSON in headers file: {e}",
                param_hint="'--headers-file'",
            ) from e

    # Parse as text: "Name: Value" per line
    headers: dict[str, str] = {}
    for line_num, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise click.BadParameter(
                f"Invalid header format at line {line_num}: {line!r} "
                "(expected 'Name: Value')",
                param_hint="'--headers-file'",
            )
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()

    return headers


def _display_auth_info(config: Config, con: Console) -> None:
    """Display configured authentication info in verbose mode."""
    auth = config.auth
    all_headers = auth.get_auth_headers()

    if not all_headers and not auth.cookies:
        return

    con.print("[cyan]Authentication Configuration:[/cyan]")

    if all_headers:
        con.print(f"  Custom headers: {len(all_headers)}")
        for name, value in all_headers.items():
            # Mask sensitive values
            if len(value) > 20:
                display = value[:8] + "..." + value[-4:]
            else:
                display = value
            # Extra masking for auth-related headers
            lower_name = name.lower()
            if lower_name in ("authorization", "x-api-key", "x-auth-token"):
                display = value[:8] + "****" if len(value) > 8 else "****"
            con.print(f"    {name}: {display}")

    if auth.cookies:
        con.print(f"  Cookies: {len(auth.cookies)} configured")

    if config.crawler.user_agent != CrawlerConfig().user_agent:
        con.print(f"  User-Agent: {config.crawler.user_agent[:60]}")

    con.print()


def _import_cookies(
    cookies_file: str | None,
    cookies_from: str | None,
    quiet: bool,
    target_urls: list[str] | None = None,
) -> dict[str, str]:
    """Import cookies from file or browser."""
    cookies: dict[str, str] = {}

    if cookies_file and cookies_from:
        raise click.UsageError("Cannot specify both --cookies-file and --cookies-from")

    if cookies_file or cookies_from:
        from bundleInspector.core.cookie_import import import_cookies

        source = cookies_file or cookies_from
        assert source is not None

        # Extract domain from target URLs for browser cookie filtering
        domain = ""
        if cookies_from and target_urls:
            from urllib.parse import urlparse as _urlparse
            for url in target_urls:
                parsed = _urlparse(url)
                if parsed.hostname:
                    domain = parsed.hostname
                    break

        try:
            cookies = import_cookies(source, domain=domain)
            if not quiet:
                console.print(
                    f"[green]Imported {len(cookies)} cookies from "
                    f"{cookies_file or cookies_from}[/green]"
                )
        except Exception as e:
            console.print(f"[yellow]Cookie import warning: {e}[/yellow]")

    return cookies


def _generate_wordlist(
    report: Report,
    mode: str,
    report_path: Path,
    quiet: bool,
) -> None:
    """Generate fuzzing wordlist from report findings."""
    from bundleInspector.reporter.wordlist_reporter import WordlistReporter, generate_wordlists

    if mode == "all":
        wordlists = generate_wordlists(report)
        for wl_mode, content in wordlists.items():
            wl_path = report_path.parent / f"wordlist_{wl_mode}.txt"
            atomic_publish_text(wl_path, content)
            lines = len(content.strip().split("\n")) if content.strip() else 0
            if not quiet:
                console.print(f"  [green]Wordlist ({wl_mode}): {wl_path} ({lines} entries)[/green]")
    else:
        reporter = WordlistReporter(mode=mode)
        content = reporter.generate(report)
        wl_path = report_path.parent / f"wordlist_{mode}.txt"
        atomic_publish_text(wl_path, content)
        lines = len(content.strip().split("\n")) if content.strip() else 0
        if not quiet:
            console.print(f"  [green]Wordlist ({mode}): {wl_path} ({lines} entries)[/green]")


def _generate_api_map(report: Report, report_path: Path, quiet: bool) -> None:
    """Generate API map from report findings."""
    from bundleInspector.correlator.api_map import build_api_map

    builder = build_api_map(report)

    # Save JSON API map
    json_path = report_path.parent / "api_map.json"
    atomic_publish_text(json_path, builder.to_json())

    # Save ASCII tree
    tree_path = report_path.parent / "api_map.txt"
    tree_content = builder.to_tree_string()
    atomic_publish_text(tree_path, tree_content)

    if not quiet:
        # Print tree summary to console
        total_domains = len(builder.domains)
        total_endpoints = sum(d.total_endpoints for d in builder.domains.values())
        console.print(f"\n[bold]API Map: {total_domains} domains, {total_endpoints} endpoints[/bold]")

        # Print truncated tree (first 30 lines)
        tree_lines = tree_content.split("\n")
        for line in tree_lines[:30]:
            console.print(f"  {line}")
        if len(tree_lines) > 30:
            console.print(f"  ... ({len(tree_lines) - 30} more lines)")

        console.print(f"  [green]API map saved to: {json_path}[/green]")
        console.print(f"  [green]API tree saved to: {tree_path}[/green]")


if __name__ == "__main__":
    main()
