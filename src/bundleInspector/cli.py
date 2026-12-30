"""
BundleInspector CLI interface.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import heapq
import inspect
import json
import logging
import sys
import warnings
from collections.abc import AsyncGenerator, Callable, Iterator, Sequence
from contextlib import ExitStack, closing
from itertools import islice
from pathlib import Path
from time import perf_counter
from typing import TYPE_CHECKING, Any, Literal, TypedDict, cast
from urllib.parse import urlsplit

import click
import structlog
from click.core import ParameterSource
from pydantic import BaseModel, ValidationError
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from bundleInspector import __version__
from bundleInspector.collector.local import LocalCollector
from bundleInspector.config import (
    SERVER_PROBE_GROUPS,
    SERVER_PROBE_PRESETS,
    Config,
    CrawlerConfig,
    CredentialSet,
    LogLevel,
    OutputFormat,
    ServerProbeGroup,
    normalize_output_locale,
    origin_key,
)
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.asset_analyzer import _virtual_event_summary
from bundleInspector.core.checkpoint_schedule import DurableCheckpointSchedule
from bundleInspector.core.collection_limits import BYPASS_NOTE_CODE, CollectionLimitPolicy
from bundleInspector.core.completeness_semantics import (
    CHECKPOINT_PERSISTENCE_FAILED_CODE,
    COVERAGE_PRESERVED_KEY,
    analysis_event_issue,
    confidence_threshold_summary,
    coverage_signal,
    merge_coverage_preserved,
)
from bundleInspector.core.cookie_import import (
    ImportedCookie,
    cookies_for_host,
    flatten_cookies,
)
from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    ensure_correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.dedup import STRONGEST_CONTENT_LOCATION_METADATA_KEY
from bundleInspector.core.download_surface import (
    _download_surface_sort_key,
    download_surfaces,
    iter_download_surfaces,
    risk_label,
)
from bundleInspector.core.execution_policy import automatic_execution, resolve_execution_plan
from bundleInspector.core.informational_events import status_events, status_issues
from bundleInspector.core.isolated_sourcemap import (
    run_local_sourcemap_preparation,
    supports_local_sourcemap_worker,
)
from bundleInspector.core.local_asset_execution import asset_aggregate_issue_details
from bundleInspector.core.multi_target import MAX_TARGET_CONCURRENCY, validate_parent_job_id
from bundleInspector.core.orchestrator import (
    BundleInspector,
    _checkpoint_journal_records,
    _supports_journal_collaborators,
)
from bundleInspector.core.performance_cli import (
    bind_local_identity,
    finalize_local_assets,
    observe_cli_output,
    observe_local_analysis,
    observe_local_checkpoint,
    observe_local_collection,
    observe_local_publication,
    observed_analysis_status,
    performance_receipt_options,
    record_analysis_status,
    record_analysis_terminal,
    record_cli_failure,
    record_local_asset,
    record_local_checkpoint,
    record_local_publication_result,
    record_local_stage,
    record_local_terminal,
)
from bundleInspector.core.performance_metrics import current_collector, measured_span
from bundleInspector.core.progress import PipelineStage, StageProgress
from bundleInspector.core.report_finalizer import (
    LegacyMaskingOptionWarning,
    apply_legacy_masking_warning,
    correlation_graph_completeness_issue,
    finalize_report,
    finalize_report_for_output,
    is_canonical_report,
    mark_report_presentation_only,
)
from bundleInspector.core.report_merge import SubJobOutcome
from bundleInspector.core.resume_policy import (
    build_local_resume_signature,
    build_stage_state_with_resume_signature,
    checkpoint_matches_resume_signature,
    embed_report_resume_signature,
    local_input_sizes,
    report_matches_resume_signature,
)
from bundleInspector.core.runtime_observation import (
    mark_runtime_observation,
    runtime_observation_marker,
)
from bundleInspector.core.safe_http import normalized_origin
from bundleInspector.core.source_limits import SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.core.targets import (
    TARGET_MODES,
    TargetInputError,
    TargetMode,
    TargetPlan,
    TargetSpec,
    build_targets,
    read_targets_file,
)
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.core.triage import (
    finding_effective_risk_score,
    finding_effective_risk_tier,
    finding_effective_severity,
    finding_is_noise,
)
from bundleInspector.core.worker_reserve import current_worker_reserve, shares_workers
from bundleInspector.entrypoint import bounded_command
from bundleInspector.reporter.base import BaseReporter
from bundleInspector.reporter.command_output import (
    INDEX_LIMIT_ERRORS,
    OutputIndexLimit,
    disclose_output_index_limit,
    output_index_limit,
    output_index_limit_warning,
    try_native_command_output,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.journal_command import (
    JournalCommandReport,
    journal_command_output,
    retain_journal_command_report,
)
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.output_policy import _OutputPolicy
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.reporter.source_session import (
    register_report_sources,
    report_source_reader,
    report_source_session,
    share_report_sources,
)
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    UnsafePathError,
    atomic_publish_text,
    atomic_publish_text_chunks,
)
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import (
    Finding,
    JSAsset,
    PipelineCheckpoint,
    Report,
    TerminalAnalysisPublicationSnapshotV1,
    TerminalAnalysisPublicationSnapshotV2,
)
from bundleInspector.storage.persisted_body_fallback import PersistedBodyFallback
from bundleInspector.utils.console_encoding import force_utf8_console

if TYPE_CHECKING:
    from bundleInspector.core.asset_executor import SlotOutcome
    from bundleInspector.reporter.package_output import StoredPackageSnapshot
    from bundleInspector.storage.analysis_finding_journal import AnalysisFindingJournal
    from bundleInspector.storage.models import ServerInfoReport


class _LocalJournalOptions(TypedDict, total=False):
    finding_journal: AnalysisFindingJournal
    restored_findings: Sequence[Finding] | None


class _PublicationPackageOptions(TypedDict, total=False):
    report_package_max_bytes: int


console = Console()
logger = structlog.get_logger()

# Severity ordering (ascending) for the --fail-on CI gate.
_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


_FAIL_ON_HELP = (
    "CI gate: exit with code 2 if any finding's EFFECTIVE SEVERITY is at or above this level. "
    "Effective severity is the detector severity after noise demotion (vendor / likely-FP -> info) "
    "and the one-step low-confidence demotion; it is not the P0-P3 risk tier used to rank the "
    "console and dashboard (use --fail-on-tier for that). Exit 1 still means a tool error."
)
_FAIL_ON_TIER_HELP = (
    "CI gate on the EFFECTIVE RISK TIER (the P0-P3 ranking shown in the console and dashboard): "
    "exit with code 2 if any finding's effective tier is at or above this tier (P0 is the most "
    "severe). Independent of --fail-on; when both are given, either gate can fail the run."
)


_SERVER_PROBES_HELP = (
    "Send a small number of extra requests to identify server software. Off by default. "
    f"Use {', '.join(SERVER_PROBE_PRESETS)}, or a comma-separated list of {', '.join(SERVER_PROBE_GROUPS)}. "
    "Use only on systems you are authorized to test. Requests go only to first-party, in-scope hosts "
    "that this scan already contacted. No cookies or credentials are attached. "
    '"extended" sends malformed requests to random paths and may cause error log entries. '
    '"waf" sends harmless strings that filters may block; it can trigger alerts or a temporary block of '
    'your address. "dns" sends the names of the scanned hosts to a public DNS-over-HTTPS resolver '
    "(Cloudflare or Google, see server_info.doh_resolver); do not use it if the names are confidential. "
    '"origin" contacts an address only if that address is written in the scope.'
)


def _fail_on_severity_matches(report: Report | JournalCommandReport, fail_on: str | None) -> int:
    """Count findings whose effective severity meets the --fail-on threshold (0 when unset)."""
    if not fail_on:
        return 0
    threshold = fail_on.lower()
    if threshold not in _SEVERITY_ORDER:
        return 0
    min_rank = _SEVERITY_ORDER.index(threshold)
    return sum(
        1 for f in (report.findings or [])
        if finding_effective_severity(f) in _SEVERITY_ORDER
        and _SEVERITY_ORDER.index(finding_effective_severity(f)) >= min_rank
    )


def _fail_on_severity_message(matched: int, fail_on: str) -> str:
    return (
        f"[red]✗ fail-on gate: {matched} actionable finding(s) at effective severity "
        f">= {fail_on.lower()} (exit 2)[/red]"
    )


def _apply_fail_on_gate(report: Report | JournalCommandReport, fail_on: str | None) -> None:
    """Exit with code 2 if any finding meets or exceeds the --fail-on severity.

    Distinct from exit 1 (tool error / interrupt): exit 2 means the scan ran fine and
    found something at or above the configured gate. Intended for CI. No-op when unset.
    The report is already written by the time this runs, so the artifact is preserved.
    The gate compares EFFECTIVE SEVERITY (see ``core.triage``), not the risk tier.
    """
    matched = _fail_on_severity_matches(report, fail_on)
    if matched and fail_on:
        console.print(_fail_on_severity_message(matched, fail_on))
        sys.exit(2)


# DQ-O04: risk-tier ordering, most severe (P0) to least (P3), for the output.min_risk_tier filter.
_RISK_TIER_ORDER = ["P0", "P1", "P2", "P3"]
# --fail-on-tier accepts only actionable tiers; P3 would gate on every informational clue.
_FAIL_ON_TIER_CHOICES = ("P0", "P1", "P2")


def _fail_on_tier_matches(report: Report | JournalCommandReport, fail_on_tier: str | None) -> int:
    """Count findings whose effective risk tier is at or above ``fail_on_tier`` (0 when unset)."""
    if not fail_on_tier:
        return 0
    threshold = fail_on_tier.upper()
    if threshold not in _FAIL_ON_TIER_CHOICES:
        return 0
    max_rank = _RISK_TIER_ORDER.index(threshold)
    matched = 0
    for finding in report.findings or []:
        tier = finding_effective_risk_tier(finding)
        if tier in _RISK_TIER_ORDER and _RISK_TIER_ORDER.index(tier) <= max_rank:
            matched += 1
    return matched


def _apply_ci_gates(
    report: Report | JournalCommandReport,
    fail_on: str | None,
    fail_on_tier: str | None,
) -> None:
    """Apply --fail-on and --fail-on-tier; exit 2 once if either matched.

    Without --fail-on-tier this is exactly ``_apply_fail_on_gate`` (same message, same exit code),
    so existing CI pipelines keep their semantics.
    """
    severity_matched = _fail_on_severity_matches(report, fail_on)
    tier_matched = _fail_on_tier_matches(report, fail_on_tier)
    if severity_matched and fail_on:
        console.print(_fail_on_severity_message(severity_matched, fail_on))
    if tier_matched and fail_on_tier:
        console.print(
            f"[red]✗ fail-on-tier gate: {tier_matched} finding(s) at effective risk tier "
            f"{fail_on_tier.upper()} or above (exit 2)[/red]"
        )
    if severity_matched or tier_matched:
        sys.exit(2)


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

    if config.performance.execution == "isolated" and type(report) is Report:
        # The selected findings are independently copied below. Do not first
        # deep-copy the full finding array only to discard that duplicate graph.
        # Retain the existing custom-Report copy path and legacy behavior.
        rendered = report.model_copy(update={"findings": []}).model_copy(deep=True)
    else:
        rendered = report.model_copy(deep=True)
    rendered.findings = [finding.model_copy(deep=True) for finding in kept]

    policy = _OutputPolicy(
        sev_floor, tier_ceiling, out.include_snippets, out.snippet_context_lines, out.include_ast,
    )
    for finding in rendered.findings:
        policy.transform(finding)
    rendered.compute_summary()
    if report_source_reader(report) is not None and not share_report_sources(report, rendered):
        raise ValueError("Report source context is unavailable after output projection")
    return rendered


_NATIVE_OUTPUT_FILTERS = _apply_output_filters
_NATIVE_OUTPUT_SEVERITY = finding_effective_severity
_NATIVE_OUTPUT_TIER = finding_effective_risk_tier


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


def _check_worker_memory_settings(config: Config, *, quiet: bool) -> None:
    """Refuse a plan without a worker; say when the configured worker limit does nothing."""
    settings = config.performance
    limit = settings.worker_memory_limit_mib
    plan = resolve_execution_plan(config)
    if settings.execution != "isolated":
        if isinstance(limit, int) and not quiet:
            console.print(
                "[yellow]performance.worker_memory_limit_mib works only with performance.execution: isolated "
                f"and is ignored here. Set that, or run the command under 'bundleInspector bounded --memory-limit-mib {limit}'."
                "[/yellow]")
        return
    if plan.effective_workers > 0:
        return
    job_memory = plan.job_memory_bytes // (1024 * 1024)
    available = max(0, job_memory - settings.controller_reserve_mib)
    name, needed = (
        ("worker_memory_limit_mib", limit)
        if isinstance(limit, int) and limit >= settings.worker_reserve_mib
        else ("worker_reserve_mib", settings.worker_reserve_mib)
    )
    raise click.UsageError(
        f"No analysis worker fits the memory settings: performance.{name} is {needed} MiB, and "
        f"job_memory_mib ({job_memory}) minus controller_reserve_mib ({settings.controller_reserve_mib}) "
        f"leaves {available} MiB for all workers. Raise performance.job_memory_mib to at least "
        f"{needed + settings.controller_reserve_mib}, or lower performance.{name}."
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
        if config.server_info.enabled and config.server_info.probes:
            summary_bits.append(f"server_probes={','.join(config.server_info.probes)}")

    if config.resume:
        summary_bits.append("resume=on")
    if config.job_id:
        summary_bits.append(f"job={config.job_id}")

    if extra_fields:
        summary_bits.extend(f"{key}={value}" for key, value in extra_fields.items())

    console.print(" | ".join(summary_bits))

    plan = resolve_execution_plan(config, remote=mode == "Remote scan")
    work_timeout = (
        f"{plan.per_asset_timeout_seconds:g}s"
        if plan.per_asset_timeout_seconds is not None else "none"
    )
    plan_bits = [
        f"execution={plan.execution_mode}",
        f"workers={plan.effective_workers}",
        f"cpu_limit={plan.effective_cpu_count}",
        f"work_timeout={work_timeout}",
        *(
            [f"size_allowance={plan.per_asset_timeout_per_mib:g}s/MiB"]
            if plan.per_asset_timeout_per_mib is not None else []
        ),
        f"parse_cache={'eligible' if plan.parse_cache_enabled else 'off'}",
        f"ir_cache={'eligible' if plan.ir_cache_enabled else 'off'}",
        f"static_cache={'eligible' if plan.static_cache_enabled else 'off'}",
    ]
    if plan.execution_mode == "isolated":
        settings = config.performance
        plan_bits.extend([
            f"admission_memory={plan.job_memory_bytes // (1024 * 1024)}MiB",
            "worker_memory_limit=" + (
                f"{plan.worker_memory_limit_bytes // (1024 * 1024)}MiB"
                if plan.worker_memory_limit_bytes is not None else "none"
            ),
            f"startup_timeout={settings.worker_start_timeout_s:g}s",
            f"result_timeout={settings.result_timeout_s:g}s",
            f"commit_timeout={settings.commit_timeout_s:g}s",
        ])
    console.print("Execution plan | " + " | ".join(plan_bits), markup=False)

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
                "max_pages": _limit_label(config.crawler.max_pages),
                "max_js_files": _limit_label(config.crawler.max_js_files),
                "explore_routes": str(config.crawler.explore_routes).lower(),
                "max_route_exploration": _limit_label(config.crawler.max_route_exploration),
                "max_asset_size": f"{config.crawler.max_file_size // (1024 * 1024)} MiB",
            }
        )
    if extra_fields:
        rows.update(extra_fields)

    for key, value in rows.items():
        debug_table.add_row(key, value)

    console.print(debug_table)
    console.print()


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
    force_utf8_console()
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


@main.command()
@click.pass_context
@click.argument("urls", nargs=-1, required=False)
@click.option(
    "--config",
    "config_file",
    type=click.Path(exists=True, dir_okay=False),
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
    help="Session cookies (name=value); repeat the flag, or separate several with ';'",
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
    "--max-pages",
    type=int,
    default=None,
    help="Pages to visit (default: 100). Use --no-collection-limits to lift it.",
)
@click.option(
    "--max-js-files",
    type=int,
    default=None,
    help="JavaScript assets to collect (default: 1000). "
         "Use --no-collection-limits to lift it.",
)
@click.option(
    "--max-routes",
    type=int,
    default=None,
    help="Client routes to explore (default: 20; 0 disables exploration). "
         "Use --no-collection-limits to lift it.",
)
@click.option(
    "--max-asset-size",
    type=click.IntRange(0, SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX // (1024 * 1024)),
    default=None,
    help="Largest third-party or out-of-scope asset to collect, in MiB (default: 10, ceiling 64). "
         "First-party, in-scope assets are collected up to the storage ceiling instead; "
         "--bounded-first-party applies this bound to them too.",
)
@click.option(
    "--no-collection-limits",
    is_flag=True,
    help="Lift the page, asset and route counts for this scan. The captured-body queue and the "
         "third-party per-asset size bound stay in place.",
)
@click.option(
    "--bounded-first-party",
    is_flag=True,
    help="Apply the redirect, size and request-spacing limits to first-party, in-scope URLs as "
         "well (crawler.first_party_unbounded: false). By default they are collected without them.",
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
    "--server-info/--no-server-info",
    "server_info",
    default=None,
    help="Identify the servers, frameworks and services behind the responses this scan receives "
         "anyway. No request is added. On by default.",
)
@click.option(
    "--server-probes",
    default=None,
    metavar="GROUPS",
    help=_SERVER_PROBES_HELP,
)
@click.option(
    "--server-probe-budget",
    type=click.IntRange(1, 64),
    default=None,
    help="Maximum number of extra requests or connections per origin (default 40, enough for every "
         "group). With a lower value some groups are shortened or skipped, and the report says so.",
)
@click.option(
    "--headers-file",
    type=click.Path(exists=True, dir_okay=False),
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
    type=click.Path(exists=True, dir_okay=False),
    help="Import cookies from file (JSON, Netscape, header string)",
)
@click.option(
    "--cookies-from",
    type=click.Choice(["chrome", "firefox", "edge", "chromium"]),
    help="Import cookies from browser",
)
@click.option(
    "--share-credentials-across-targets",
    is_flag=True,
    help=(
        "Send credentials that carry no host (--cookie, --header, --bearer-token, --basic-auth) "
        "to every target. Off by default: one session is normally valid for one site, so sharing "
        "hands each target the others' session. Use it only when the credentials genuinely span "
        "the targets, such as a single SSO cookie."
    ),
)
@click.option(
    "--targets-file",
    "targets_file",
    default=None,
    help=(
        "Read targets from a file ('-' reads standard input) and add them to any URL arguments: "
        "one URL per line with optional TAB-separated label and group, or YAML/JSON "
        "'targets: [{urls, label, group, auth}]'."
    ),
)
@click.option(
    "--target-mode",
    type=click.Choice(list(TARGET_MODES)),
    default="origin",
    show_default=True,
    help=(
        "How URLs become targets: one per origin, one per URL, or 'single' to scan every URL as "
        "one job. Two or more targets are scanned one sub-job each and merged into one report."
    ),
)
@click.option(
    "--target-concurrency",
    type=click.IntRange(1, MAX_TARGET_CONCURRENCY),
    default=1,
    show_default=True,
    help="Targets scanned at the same time. Each runs its own crawler, so memory grows with it.",
)
@click.option(
    "--target-group",
    default=None,
    help="Group name given to the targets passed as URL arguments.",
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
    type=click.Path(exists=True, dir_okay=False),
    help="Load custom regex rules from JSON/YAML",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["info", "low", "medium", "high", "critical"], case_sensitive=False),
    help=_FAIL_ON_HELP,
)
@click.option(
    "--fail-on-tier",
    "fail_on_tier",
    type=click.Choice(list(_FAIL_ON_TIER_CHOICES), case_sensitive=False),
    help=_FAIL_ON_TIER_HELP,
)
@click.option(
    "--chains",
    is_flag=True,
    default=False,
    help="After the findings, print unified DOM/stored-XSS ATTACK CHAINS "
         "(sink indicator + static dataflow + upload correlation grouped per sink; impact unverified).",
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
@performance_receipt_options
@report_source_session()
def scan(
    ctx: click.Context,
    urls: tuple[str],
    config_file: str | None,
    scope: tuple[str],
    cookie: tuple[str],
    header: tuple[str],
    depth: int,
    max_pages: int | None,
    max_js_files: int | None,
    max_routes: int | None,
    max_asset_size: int | None,
    no_collection_limits: bool,
    bounded_first_party: bool,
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
    server_info: bool | None,
    server_probes: str | None,
    server_probe_budget: int | None,
    headers_file: str | None,
    bearer_token: str | None,
    basic_auth: str | None,
    user_agent: str | None,
    cookies_file: str | None,
    cookies_from: str | None,
    share_credentials_across_targets: bool,
    targets_file: str | None,
    target_mode: TargetMode,
    target_concurrency: int,
    target_group: str | None,
    resume: bool,
    job_id: str | None,
    rules_file: str | None,
    fail_on: str | None,
    fail_on_tier: str | None,
    chains: bool,
    first_party_only: bool,
) -> None:
    """Scan URLs for JavaScript security findings.

    Examples:

        bundleInspector scan https://example.com

        bundleInspector scan https://example.com --scope "*.example.com"

        bundleInspector scan https://example.com -c "session=abc123" -o report.json

        bundleInspector scan https://a.example https://b.example --target-concurrency 2

        bundleInspector scan --targets-file targets.txt
    """
    plan = _scan_target_plan(urls, targets_file, target_mode, target_group)
    multi_target = plan.uses_runner()
    # Without a targets file, one target (or `--target-mode single`) scans exactly as before.
    scan_urls = list(urls) if targets_file is None and not multi_target else plan.seed_urls

    base_config = _load_cli_config(config_file)
    effective_quiet = _resolve_base_flag(ctx, base_config, "quiet", quiet)

    # Import cookies from file or browser
    imported_cookies = _import_cookies(cookies_file, cookies_from, effective_quiet, target_urls=scan_urls)

    # Import headers from file
    imported_headers = _load_headers_file(headers_file) if headers_file else {}

    # Build config
    config = _build_config(
        ctx=ctx,
        urls=scan_urls,
        scope_domains=list(scope),
        cookies=list(cookie),
        headers=list(header),
        depth=depth,
        rate_limit=rate_limit,
        headless=not no_headless,
        max_pages=max_pages,
        max_js_files=max_js_files,
        max_routes=max_routes,
        max_asset_size=max_asset_size,
        no_collection_limits=no_collection_limits,
        output_format=format,
        output_file=output,
        verbose=verbose,
        debug=debug,
        quiet=quiet,
        extra_cookies=imported_cookies,
        extra_headers=imported_headers,
        share_credentials_across_targets=share_credentials_across_targets,
        bearer_token=bearer_token,
        basic_auth=basic_auth,
        user_agent=user_agent,
        base_config=base_config,
        resume=resume,
        job_id=job_id,
        rules_file=rules_file,
        locale=locale,
        # Each target's sub-job adds its own seed domains (F01 §8.2).
        add_seed_scope=not multi_target,
    )
    if multi_target and config.job_id:
        try:
            validate_parent_job_id(config.job_id)
        except ValueError as error:
            raise click.BadParameter(str(error), param_hint="'--job-id'") from error
    if bounded_first_party:
        config.crawler.first_party_unbounded = False
    _apply_server_info_options(config, server_info, server_probes, server_probe_budget)
    config.performance.execution = automatic_execution(config)

    quiet = config.quiet
    verbose = config.verbose
    debug = config.log_level == LogLevel.DEBUG
    format = config.output.format.value
    output = str(config.output.output_file) if config.output.output_file else None
    _configure_cli_logging(debug=debug, verbose=verbose, quiet=quiet)
    _configure_report_spools(config.temp_dir or config.cache_dir)

    if not quiet and not no_banner:
        print_banner()
    _check_worker_memory_settings(config, quiet=quiet)
    if not quiet:
        _print_runtime_context(
            mode="Remote scan",
            target_count=len(plan.targets) if multi_target else len(scan_urls),
            config=config,
            debug=debug,
        )
        for warning in plan.warnings:
            console.print(f"[yellow]{escape(warning)}[/yellow]")
        _print_probe_notices(config)

    # Display configured headers in verbose mode
    if (verbose or debug) and not quiet:
        _display_auth_info(config, console)

    # Run scan
    try:
        reporter = _build_reporter(config)
        with journal_command_output(_command_can_retain_journal(config, reporter) and not chains):
            report: Report | JournalCommandReport
            if multi_target:
                report = asyncio.run(_run_multi_target_scan(
                    plan, config, quiet, concurrency=target_concurrency, verbose=verbose, debug=debug,
                ))
            else:
                report = asyncio.run(_run_scan(scan_urls, config, quiet, verbose=verbose, debug=debug))
        record_analysis_terminal(report)
        with observe_cli_output():
            masking_warning = _apply_legacy_masking_notice(report)
            output_path = _resolve_output_path(
                config=config,
                explicit_output=output,
                default_basename="bundleInspector_report",
            )

            if type(report) is not JournalCommandReport:
                finalize_report_for_output(cast(Report, report))
            if config.performance.execution == "isolated" and type(reporter) in (
                JSONReporter, SARIFReporter, DashboardReporter,
            ):
                _publish_streaming_output(reporter, report, output_path, config)
            else:
                with measured_span("output"):
                    ordinary = report.materialize() if type(report) is JournalCommandReport else cast(Report, report)
                    content = reporter.generate(_apply_output_filters(ordinary, config))
                with measured_span("commit"):
                    atomic_publish_text(output_path, content)

        if not quiet:
            _print_summary(report, show_chains=chains, first_party_only=first_party_only, verbose=verbose)
            console.print(f"\n[green]Report saved to: {output_path}[/green]")
        _print_legacy_masking_warning(masking_warning)

        # Generate wordlist
        if wordlist:
            _generate_wordlist(report, wordlist, output_path, quiet)

        # Generate API map
        if api_map:
            _generate_api_map(report, output_path, quiet)

        # CI gates: exit 2 if findings meet the severity and/or effective-tier threshold.
        _apply_ci_gates(report, fail_on, fail_on_tier)

    except KeyboardInterrupt:
        record_cli_failure("cancelled")
        console.print("\n[yellow]Scan cancelled[/yellow]")
        sys.exit(1)
    except Exception as e:
        record_cli_failure("failed")
        console.print(f"\n[red]Error: {e}[/red]")
        if verbose:
            raise
        sys.exit(1)


def _scan_target_plan(
    urls: tuple[str, ...],
    targets_file: str | None,
    target_mode: TargetMode,
    target_group: str | None,
) -> TargetPlan:
    """The scan's targets (F01 §7): URL arguments first, then the targets file."""
    if not urls and targets_file is None:
        raise click.UsageError("Missing argument 'URLS...' (or give --targets-file).")
    try:
        rows = (
            read_targets_file(targets_file) if targets_file is not None else []
        )
        plan = build_targets(list(urls), rows, mode=target_mode, group=target_group)
    except TargetInputError as error:
        raise click.UsageError(str(error)) from error
    if not plan.runnable:
        raise click.UsageError("No valid http(s) target URL was given.")
    return plan


async def _run_multi_target_scan(
    plan: TargetPlan,
    config: Config,
    quiet: bool,
    *,
    concurrency: int,
    verbose: bool = False,
    debug: bool = False,
) -> Report:
    """Run one sub-job per target and merge them (F01 §8), with per-target progress."""
    from bundleInspector.core.multi_target import MultiTargetRunner

    if quiet:
        return await MultiTargetRunner(plan, config, concurrency=concurrency).run()

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.fields[stage_label]}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total} targets"),
        TextColumn("{task.fields[detail]}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(
            "targets", total=len(plan.runnable), stage_label="Targets", detail="",
        )

        def prefix(spec: TargetSpec) -> str:
            return escape(f"[{spec.label}]")

        def on_target_start(spec: TargetSpec) -> None:
            progress.update(task, detail=escape(spec.label))
            progress.console.print(f"[cyan]→ {prefix(spec)}[/cyan] scanning")

        def on_target_complete(spec: TargetSpec, outcome: SubJobOutcome) -> None:
            progress.advance(task)
            if outcome.status == "failed":
                progress.console.print(
                    f"[red]✗ {prefix(spec)}[/red] failed ({escape(outcome.status_reason or '')})"
                )
            else:
                progress.console.print(f"[green]✓ {prefix(spec)}[/green] {outcome.status}")

        def inspector(sub_config: Config, spec: TargetSpec) -> BundleInspector:
            label = prefix(spec)

            def on_stage_start(stage: PipelineStage) -> None:
                if verbose or debug:
                    progress.console.print(f"[dim]{label}[/dim] [cyan]→ {_stage_label(stage)}[/cyan]")

            def on_stage_detail(stage: PipelineStage, detail: str) -> None:
                if debug:
                    progress.console.print(f"[dim]{label} {_stage_label(stage)}[/dim] {detail}")

            def on_resume(report: Report) -> None:
                progress.console.print(f"[yellow]{label} Resumed stored report[/yellow]")

            return BundleInspector(
                config=sub_config,
                on_stage_start=on_stage_start,
                on_stage_detail=on_stage_detail,
                on_resume=on_resume,
            )

        report = await MultiTargetRunner(
            plan,
            config,
            concurrency=concurrency,
            inspector_factory=inspector,
            on_target_start=on_target_start,
            on_target_complete=on_target_complete,
        ).run()
        progress.update(
            task, stage_label="Complete", detail=f"{report.summary.total_findings} findings",
        )
        return report


async def _run_scan(
    urls: list[str],
    config: Config,
    quiet: bool,
    *,
    verbose: bool = False,
    debug: bool = False,
) -> Report | JournalCommandReport:
    """Run the scan with progress display."""
    retain_asset_bodies = _reporter_requires_asset_bodies(config, _build_reporter(config))

    async def scan(finder: BundleInspector) -> Report | JournalCommandReport:
        if retain_asset_bodies:
            return await finder.scan(urls)
        return await finder.scan(urls, retain_asset_bodies=False)

    if quiet:
        finder = BundleInspector(config)
        return await scan(finder)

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
            stage_counts[stage] = (completed, stage_progress.total)
            stage_runtime_detail.pop(stage, None)
            last_debug_detail.pop(stage, None)
            detail = (
                f"{completed}/{stage_progress.total} complete"
                if stage_progress.total
                else "complete"
            )
            progress.update(task, stage_label=label, detail=detail)
            if debug:
                _emit(
                    f"[green]✓ {label}[/green] "
                    f"{completed}/{stage_progress.total or completed} "
                    f"(failed={stage_progress.failed}, {duration:.2f}s)"
                )
            elif verbose:
                _emit(f"[green]✓ {label}[/green] {detail}")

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
            stage_runtime_detail[stage] = detail
            progress.update(
                task,
                stage_label=_stage_label(stage),
                detail=_compose_detail(stage, default=detail),
            )
            if debug and last_debug_detail.get(stage) != detail:
                last_debug_detail[stage] = detail
                _emit(f"[dim]{_stage_label(stage)}[/dim] {detail}")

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
        report = await scan(finder)
        progress.update(
            task,
            completed=100,
            stage_label="Complete",
            detail=f"{report.summary.total_findings} findings",
        )
        return report


def _configure_report_spools(work_area: Path) -> None:
    """Keep this command's report spools inside its private work area (S-5).

    `storage.private_spool` creates them under `<work_area>/.report-spools/` instead of the OS
    temporary directory and removes the spools a killed command left there; the area is released
    when the command ends. An unusable work area fails the command like any unusable cache.
    """
    from bundleInspector.storage import private_spool

    private_spool.configure(work_area)
    context = click.get_current_context(silent=True)
    if context is not None:
        context.call_on_close(private_spool.release)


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
    max_pages: int | None = None,
    max_js_files: int | None = None,
    max_routes: int | None = None,
    max_asset_size: int | None = None,
    no_collection_limits: bool = False,
    extra_cookies: tuple[ImportedCookie, ...] = (),
    extra_headers: dict[str, str] | None = None,
    share_credentials_across_targets: bool = False,
    bearer_token: str | None = None,
    basic_auth: str | None = None,
    user_agent: str | None = None,
    base_config: Config | None = None,
    resume: bool = False,
    job_id: str | None = None,
    rules_file: str | None = None,
    locale: str | None = None,
    add_seed_scope: bool = True,
) -> Config:
    """Build configuration from CLI options.

    ``add_seed_scope=False`` (a multi-target run) keeps ``scope.allowed_domains`` to the user's
    patterns: each target's sub-job adds its own seed domains.
    """
    config = base_config.model_copy(deep=True) if base_config else Config()

    # Parse cookies. One flag may carry several cookies the way a `Cookie` header does
    # (`-c "a=1; b=2"`): `;` separates cookies and is never part of one.
    cookie_dict = dict(config.auth.cookies)
    for c in cookies:
        for pair in c.split(";"):
            if "=" in pair:
                name, value = pair.split("=", 1)
                cookie_dict[name.strip()] = value.strip()

    # An imported cookie that records its own host is attributed to that site; one that does not
    # (a bare `Cookie:` header has no host) is operator-supplied, exactly like a `-c` flag, and
    # joins the run-wide jar. `-c` keeps priority over both.
    attributed_cookies = tuple(record for record in extra_cookies if record.domain)
    unattributed_cookies = tuple(record for record in extra_cookies if not record.domain)
    if unattributed_cookies:
        merged = flatten_cookies(unattributed_cookies)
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
        _assign_option(config.scope, "allowed_domains", list(scope_domains), "--scope")
    seed_origins = _distinct_seed_origins(urls)
    single_site = len(seed_origins) <= 1
    if single_site and attributed_cookies:
        # One target: the imported jar is unambiguous, so it behaves exactly as before and
        # merges into the run-wide cookies alongside any `-c` flag.
        host = seed_origins[0][1] if seed_origins else ""
        merged = cookies_for_host(attributed_cookies, host) if host else flatten_cookies(attributed_cookies)
        merged.update(cookie_dict)
        cookie_dict = merged
    if _param_supplied(ctx, "cookie") or extra_cookies:
        _assign_option(config.auth, "cookies", cookie_dict, "--cookie")
    if _param_supplied(ctx, "header") or extra_headers:
        _assign_option(config.auth, "headers", header_dict, "--header")
    if _param_supplied(ctx, "depth"):
        _assign_option(config.crawler, "max_depth", depth, "--depth")
    # An explicit count wins over the blanket lift, so `--no-collection-limits --max-pages 500`
    # means "lift what I did not pin".
    if no_collection_limits:
        config.crawler.max_pages = None
        config.crawler.max_js_files = None
        config.crawler.max_route_exploration = None
    if max_pages is not None:
        _assign_option(config.crawler, "max_pages", max_pages, "--max-pages")
    if max_js_files is not None:
        _assign_option(config.crawler, "max_js_files", max_js_files, "--max-js-files")
    if max_routes is not None:
        _assign_option(config.crawler, "max_route_exploration", max_routes, "--max-routes")
    if max_asset_size is not None:
        config.crawler.max_file_size = max_asset_size * 1024 * 1024
    if _param_supplied(ctx, "rate_limit"):
        _assign_option(config.crawler, "rate_limit", rate_limit, "--rate-limit")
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
        _assign_option(config.auth, "bearer_token", bearer_token, "--bearer-token")
    if _param_supplied(ctx, "basic_auth"):
        _assign_option(config.auth, "basic_auth", basic_auth_tuple, "--basic-auth")
    if _param_supplied(ctx, "user_agent") and user_agent:
        config.crawler.user_agent = user_agent
    if _param_supplied(ctx, "resume"):
        config.resume = resume
    if _param_supplied(ctx, "job_id"):
        _assign_option(config, "job_id", job_id, "--job-id")
    if _param_supplied(ctx, "rules_file") and rules_file:
        config.rules.custom_rules_file = Path(rules_file)

    if not single_site:
        _apply_per_target_credentials(
            config,
            seed_origins,
            attributed_cookies,
            share=share_credentials_across_targets,
            quiet=quiet,
        )

    # Add scope from URLs
    if add_seed_scope:
        for url in urls:
            try:
                config.scope.add_seed_domain(url)
            except ValueError as error:
                raise click.UsageError(str(error)) from error

    return config


def _distinct_seed_origins(urls: list[str]) -> list[tuple[str, str, int]]:
    """Each target URL's exact origin, in order, without duplicates."""
    origins: list[tuple[str, str, int]] = []
    for url in urls:
        origin = normalized_origin(url)
        if origin is not None and origin not in origins:
            origins.append(origin)
    return origins


def _apply_per_target_credentials(
    config: Config,
    seed_origins: list[tuple[str, str, int]],
    attributed_cookies: tuple[ImportedCookie, ...],
    *,
    share: bool,
    quiet: bool,
) -> None:
    """Bind one credential set per target origin for a multi-site run.

    A single cookie jar is normally valid for a single site, so collecting several authenticated
    sites in one run must keep their sessions apart: each origin is sent the cookies the jar
    recorded for it and nothing else. Credentials the operator supplied directly (``-c``, ``-H``,
    ``--bearer-token``, ``--basic-auth``) carry no host, so they cannot be attributed; sending
    them to every target would hand each site the others' session, and the run is refused rather
    than guessing. ``--share-credentials-across-targets`` is the explicit way to say that those
    credentials really do span the targets, such as one SSO cookie.
    """
    per_origin: dict[str, CredentialSet] = {}
    for origin in seed_origins:
        cookies = cookies_for_host(attributed_cookies, origin[1])
        if share:
            cookies.update(config.auth.cookies)
        entry = CredentialSet(
            cookies=cookies,
            headers=dict(config.auth.headers) if share else {},
            bearer_token=config.auth.bearer_token if share else None,
            basic_auth=config.auth.basic_auth if share else None,
        )
        if not entry.is_empty():
            per_origin[origin_key(origin)] = entry

    unattributable = CredentialSet(
        cookies=config.auth.cookies, headers=config.auth.headers,
        bearer_token=config.auth.bearer_token, basic_auth=config.auth.basic_auth,
    )
    if not share and not unattributable.is_empty():
        named = ", ".join(
            name for name, present in (
                ("--cookie", bool(config.auth.cookies)),
                ("--header", bool(config.auth.headers)),
                ("--bearer-token", bool(config.auth.bearer_token)),
                ("--basic-auth", bool(config.auth.basic_auth)),
            ) if present
        )
        targets = ", ".join(origin_key(origin) for origin in seed_origins)
        example_origin = origin_key(seed_origins[0])
        raise click.UsageError(chr(10).join([
            f"{named} cannot be attributed to one of several targets ({targets}), and "
            "sending the same credentials to every target would hand each site the "
            "others' session.",
            "Either scan one target at a time, or supply the credentials per origin under "
            "`auth.per_origin` in a config file, for example:",
            "  auth:",
            "    per_origin:",
            f"      {example_origin}:",
            "        cookies: {session: ...}",
            "If the credentials genuinely span every target (a single SSO cookie, say), "
            "pass --share-credentials-across-targets to say so explicitly.",
        ]))

    if per_origin:
        config.auth.per_origin = {**config.auth.per_origin, **per_origin}
    if share:
        config.auth.share_across_targets = True
    if not quiet and per_origin:
        # The jar each lane sends, so a shared `Cookie:` header's pairs count too.
        attributed = sum(len(entry.request_cookies()) for entry in per_origin.values())
        console.print(
            f"[green]Bound {attributed} cookies to {len(per_origin)} targets "
            f"({'shared credentials included' if share else 'per site'})[/green]"
        )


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
        _assign_option(config, "job_id", job_id, "--job-id")
    if _param_supplied(ctx, "rules_file") and rules_file:
        config.rules.custom_rules_file = Path(rules_file)

    return config


def _limit_label(value: int | None) -> str:
    """Render a collection bound for the run summary; `None` means the bound was lifted."""
    return "unlimited" if value is None else str(value)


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


def _option_error(error: Exception) -> str:
    """What is wrong with a value, in the validator's own words.

    The text of a pydantic error also repeats the rejected input, which may be a credential.
    """
    if not isinstance(error, ValidationError):
        return str(error)
    found = error.errors(include_url=False, include_context=False, include_input=False)
    problems = []
    for problem in found[:5]:
        message = problem["msg"].removeprefix("Value error, ")
        place = ".".join(str(part) for part in problem["loc"])
        problems.append(message if place.rpartition(".")[2] in message else f"{place}: {message}")
    if len(found) > len(problems):
        problems.append(f"and {len(found) - len(problems)} more")
    return "; ".join(problems)


def _assign_option(section: BaseModel, field: str, value: object, option: str) -> None:
    """Set one validated configuration field from a command-line option.

    A value the validator rejects (a negative count, an empty cookie name, a transport-controlled
    header) is a usage error naming the option, not a traceback.
    """
    try:
        setattr(section, field, value)
    except ValueError as error:
        raise click.BadParameter(_option_error(error), param_hint=f"'{option}'") from error


def _server_probe_groups(value: str) -> list[str]:
    """The probe groups a preset or a comma-separated list names."""
    names = [name.strip().lower() for name in value.split(",") if name.strip()]
    if len(names) == 1 and names[0] in SERVER_PROBE_PRESETS:
        return list(SERVER_PROBE_PRESETS[names[0]])
    unknown = [name for name in names if name not in SERVER_PROBE_GROUPS]
    if unknown or not names:
        raise click.BadParameter(
            (f"unknown probe group {unknown[0]!r}; " if unknown else "no probe group named; ")
            + f"choose one of {', '.join(SERVER_PROBE_PRESETS)}, or a comma-separated list of "
            f"{', '.join(SERVER_PROBE_GROUPS)}",
            param_hint="'--server-probes'",
        )
    return names


def _apply_server_info_options(
    config: Config, enabled: bool | None, probes: str | None, budget: int | None,
) -> None:
    """The command line decides over the configuration file, in both directions."""
    section = config.server_info
    if enabled is not None:
        section.enabled = enabled
    if probes is not None:
        section.probes = cast("list[ServerProbeGroup]", _server_probe_groups(probes))
    if budget is not None:
        section.max_requests_per_origin = budget
    if enabled is False and probes is not None and section.probes:
        raise click.BadParameter("--server-probes needs --server-info", param_hint="'--server-probes'")


def _print_probe_notices(config: Config) -> None:
    """What the chosen server probes tell others about this scan."""
    section = config.server_info
    if not section.enabled or not section.probes:
        return
    if "dns" in section.probes:
        from bundleInspector.core.server_info.probes.doh import DOH_ENDPOINTS

        resolver = urlsplit(DOH_ENDPOINTS[section.doh_resolver][0]).hostname
        console.print(f"[yellow]DNS lookups for scanned hosts are sent to {resolver}[/yellow]")
    if "waf" in section.probes:
        console.print(
            "[yellow]The waf probe sends harmless strings that filters may block; it can trigger alerts "
            "or a temporary block of your address[/yellow]")


def _load_cli_config(config_file: str | None) -> Config | None:
    """Load a CLI configuration file when provided.

    A file that does not parse or does not validate is a usage error naming the file, not a
    traceback.
    """
    if not config_file:
        return None
    import yaml

    try:
        return Config.from_file(Path(config_file))
    except (ValueError, RecursionError, yaml.YAMLError) as error:
        # ValueError covers pydantic's ValidationError, JSONDecodeError and the option checks.
        raise click.BadParameter(f"{config_file}: {_option_error(error)}", param_hint="'--config'") from error


def _build_reporter(config: Config) -> BaseReporter:
    """Build a reporter from the effective output configuration."""
    report_format = config.output.format.value
    recordwise_redaction = config.performance.execution == "isolated"
    # Configured legacy masking options are reported once, by the OUT-01 report and console
    # warning (`_apply_legacy_masking_notice`); the reporters' library-API warning would repeat it.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", LegacyMaskingOptionWarning)
        if report_format == "html":
            # The `html` format renders the self-contained enterprise dashboard.
            return DashboardReporter(
                mask_secrets=config.rules.mask_secrets,
                secret_visible_chars=config.rules.secret_visible_chars,
                locale=config.output.locale,
                recordwise_redaction=recordwise_redaction,
            )
        if report_format == "sarif":
            return SARIFReporter(
                mask_secrets=config.rules.mask_secrets,
                secret_visible_chars=config.rules.secret_visible_chars,
                recordwise_redaction=recordwise_redaction,
            )
        return JSONReporter(
            include_raw=config.output.include_raw_content,
            mask_secrets=config.rules.mask_secrets,
            secret_visible_chars=config.rules.secret_visible_chars,
            recordwise_redaction=recordwise_redaction,
        )


def _reporter_requires_asset_bodies(config: Config, reporter: BaseReporter) -> bool:
    """Keep raw/custom consumers on their original body-owning contract."""
    return not (
        config.performance.execution == "isolated"
        and type(reporter) in (JSONReporter, SARIFReporter, DashboardReporter)
        and not (type(reporter) is JSONReporter and reporter.include_raw)
        and not (
            type(reporter) is DashboardReporter and reporter.ownership_migration_canary is not None
        )
        and not any(name in vars(reporter) for name in ("generate", "iter_generate"))
    )


def _command_can_retain_journal(config: Config, reporter: BaseReporter) -> bool:
    from bundleInspector.core import report_finalizer
    from bundleInspector.reporter.command_output import _native_output_available

    policy = _OutputPolicy.from_output(config.output)
    return (
        config.performance.execution == "isolated"
        and _apply_output_filters is _NATIVE_OUTPUT_FILTERS
        and finalize_report_for_output is report_finalizer.finalize_report_for_output
        and _native_output_available(reporter, Report(), policy)
    )


def _publish_json_output(
    reporter: JSONReporter, report: Report, output_path: Path, config: Config,
) -> None:
    """Compatibility entry point for the original JSON streaming helper."""
    _publish_streaming_output(reporter, report, output_path, config)


def _publish_streaming_output(
    reporter: BaseReporter, report: Report | JournalCommandReport, output_path: Path, config: Config,
    *, before_commit: Callable[[], None] | None = None, apply_filters: bool = True,
) -> None:
    """Stream prepared output, preserving separate output and commit terminals.

    Output preparation now includes incremental encoding and writing the
    temporary output. Commit covers the existing fsync/replace/verification.
    There is one span per boundary, not one span per text fragment.
    """
    with ExitStack() as output_phase, ExitStack() as commit_phase:
        output_phase.enter_context(measured_span("output"))
        index_limits: list[OutputIndexLimit] = []

        def ordinary_chunks() -> Iterator[str]:
            ordinary = report.materialize() if type(report) is JournalCommandReport else cast(Report, report)
            if type(report) is JournalCommandReport:
                finalize_report_for_output(ordinary)
            # A native index over its byte limit sent the output here: the output discloses it.
            for limit in index_limits:
                disclose_output_index_limit(ordinary, limit)
            selected = _apply_output_filters(ordinary, config) if apply_filters else ordinary
            return reporter.iter_generate(selected)

        def index_limit_reached(limit: OutputIndexLimit) -> None:
            index_limits.append(limit)
            click.echo(output_index_limit_warning(limit), err=True)

        chunks = None
        if (
            apply_filters and config.performance.execution == "isolated"
            and _apply_output_filters is _NATIVE_OUTPUT_FILTERS
            and finding_effective_severity is _NATIVE_OUTPUT_SEVERITY
            and finding_effective_risk_tier is _NATIVE_OUTPUT_TIER
            and _SEVERITY_ORDER == ["info", "low", "medium", "high", "critical"]
            and _RISK_TIER_ORDER == ["P0", "P1", "P2", "P3"]
        ):
            chunks = try_native_command_output(
                reporter, report.header if type(report) is JournalCommandReport else report,
                config.output, fallback=ordinary_chunks, on_index_limit=index_limit_reached,
                **({"journal_findings": report.rows} if type(report) is JournalCommandReport else {}),
            )
        if chunks is None:
            chunks = ordinary_chunks()

        def prepared() -> None:
            output_phase.close()
            commit_phase.enter_context(measured_span("commit"))
            if before_commit is not None:
                before_commit()

        close = getattr(chunks, "close", None)
        if callable(close):
            output_phase.callback(close)
        atomic_publish_text_chunks(output_path, chunks, on_prepared=prepared)


def _stored_output_locale(report: Report) -> str:
    """The output locale a stored report was written with (en when unavailable)."""
    configured_output = report.config.get("output")
    configured_locale = (
        configured_output.get("locale") if type(configured_output) is dict else None
    )
    try:
        return normalize_output_locale(configured_locale)
    except ValueError:
        return "en"


def _write_stored_package_output(
    package: StoredPackageSnapshot, format: str, locale: str | None, output_path: Path,
    check_target: Callable[[], None], *, cache_root: Path, job_id: str,
) -> None:
    """Write a stored report package's output (publish, render).

    At a native HTML / SARIF index limit, the output is written by the ordinary renderer from the
    report of exactly the commit the package pins, as the scan's command output falls back, and it
    discloses the limit (`report_output_index_limit`, plus a warning on stderr). The atomic writer
    has kept the previous destination and the producer closed its index files before that.
    """
    from bundleInspector.reporter.package_html import iter_package_html
    from bundleInspector.reporter.package_output import iter_package_json, package_report_bounds
    from bundleInspector.reporter.package_sarif import iter_package_sarif
    from bundleInspector.reporter.stored_output import load_stored_report

    if format == "sarif":
        chunks = iter_package_sarif(package)
    elif format == "html":
        chunks = iter_package_html(package, locale=locale)
    elif format == "json":
        chunks = iter_package_json(package)
    else:
        raise ValueError("stored report package output format is unsupported")
    try:
        # A writer may fail without resuming the producer. Close its
        # temporary resources deterministically on that path too.
        with closing(chunks):
            atomic_publish_text_chunks(output_path, chunks, on_prepared=check_target)
        return
    except INDEX_LIMIT_ERRORS as error:
        limit = output_index_limit(error)
    report_id, logical_size = package_report_bounds(package)
    # The package's authenticated logical size bounds the materialized report, not the 64 MiB
    # compatibility bound: like the scan's fallback, this output holds the report in memory.
    stored = asyncio.run(load_stored_report(cache_root, job_id, report_id, max_bytes=logical_size))
    if (stored.report_revision, stored.sequence) != (package.report_revision, package.sequence):
        raise ValueError("stored report commit changed during rendering")
    report = stored.report
    disclose_output_index_limit(report, limit)
    click.echo(output_index_limit_warning(limit), err=True)
    config = Config.model_validate({
        "performance": {"execution": "isolated"},
        "output": {"format": format, "locale": locale or _stored_output_locale(report)},
    })
    _publish_streaming_output(
        _build_reporter(config), report, output_path, config,
        before_commit=check_target, apply_filters=False,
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


def _print_server_evidence(info: ServerInfoReport) -> None:
    """The products of every host with the strongest evidence for each (`--verbose`)."""
    from bundleInspector.core.server_info.summary import probe_line, server_rows

    table = Table("Host", "Layer", "Product", "Evidence", title="Server evidence")
    for row in server_rows(info):
        table.add_row(*map(escape, row))
    if table.row_count:
        console.print(table)
    if info.probes:
        console.print(escape(probe_line(info)))


def _print_summary(
    report: Report | JournalCommandReport,
    show_chains: bool = False,
    first_party_only: bool = False,
    verbose: bool = False,
) -> None:
    """Print scan summary."""
    console.print()

    def _is_noise(f: Finding) -> bool:
        return finding_is_noise(f)

    all_findings = report.findings or []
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
    attributed = isinstance(report, Report) and len(report.targets) >= 2
    grid.add_row("Target", f"{len(report.targets)} targets" if attributed else target)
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
    grid.add_row("Coverage", _coverage_cell(report.completeness))
    threshold = confidence_threshold_summary(report.completeness)
    if threshold is not None:
        grid.add_row("Threshold", f"[yellow]{escape(threshold.summary_text())}[/yellow]")
    server_info = report.server_info
    if server_info is not None:
        from bundleInspector.core.server_info.summary import server_line

        grid.add_row("Server", escape(server_line(server_info, report.seed_urls)))
    console.print(Panel(grid, title="[bold]Scan Summary[/bold]", border_style="blue",
                        box=box.ROUNDED, expand=False, padding=(0, 1)))
    if server_info is not None and verbose:
        _print_server_evidence(server_info)
    if isinstance(report, Report) and attributed:
        from bundleInspector.core.targets import target_rollups

        rows = target_rollups(report)["targets"]
        table = Table("Target", "Status", "JS files", "Findings (C/H/M)", "Coverage")
        for entry in report.targets[:20]:
            row = rows[entry.id]
            counts = row["findings_by_severity"]
            severe = "/".join(str(counts.get(level, 0)) for level in ("critical", "high", "medium"))
            table.add_row(escape(entry.label), entry.status, str(row["assets_total"]),
                          f"{row['findings_total']} ({severe})", row["coverage_status"])
        console.print(table)
        if len(report.targets) > 20:
            console.print(f"(+{len(report.targets) - 20} more)")

    # No JS analyzed is almost always a fixable URL/scope/network issue -- surface remedies.
    if report.summary.total_js_files == 0:
        console.print(
            "\n[yellow]No JS files were analyzed.[/yellow] Common causes & recommended options:\n"
            "  - seed not reachable (invalid or non-http(s) URL, name does not resolve, "
            "connection refused): check the URL and that this machine can reach the target\n"
            "  - target out of scope: widen [cyan]--scope \"*.your-domain\"[/cyan]\n"
            "  - JS is injected at runtime: use a headless profile "
            "(needs [cyan]playwright install chromium[/cyan])\n"
            "  [dim](see the warnings above -- each carries a `hint=` with the exact reason)[/dim]"
        )
        return

    # --- Findings table: risk-ranked, de-duplicated, noise dimmed at the bottom ---
    if all_findings:
        console.print()
        selected: Iterator[Finding]
        if first_party_only:
            selected = (f for f in all_findings if not _is_noise(f))
            shown_count = first_party_n
            hidden_noise = noise_n
        else:
            selected = iter(all_findings)
            shown_count = len(all_findings)
            hidden_noise = 0
        shown = heapq.nsmallest(20, selected, key=_console_risk_order_key)

        limit = len(shown)
        scope = "first-party only" if first_party_only else "highest risk first"
        cap = f"    [dim]showing {limit} of {shown_count}[/dim]" if shown_count > limit else ""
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

        if shown_count > limit:
            console.print(f"  [dim]… and {shown_count - limit} more (full inventory in the saved report)[/dim]")
        if hidden_noise:
            console.print(f"  [dim](+{hidden_noise} vendor / likely-FP hidden by --first-party-only; kept in the report)[/dim]")
        elif noise_n and not first_party_only:
            console.print(f"  [dim]{noise_n} vendor/likely-FP finding(s) demoted to the bottom — --first-party-only to hide[/dim]")

    # --- Download surfaces: file-serving endpoints + their specific test (traversal/IDOR/SSRF) ---
    surface_counts = [0, 0]
    try:
        def selected_surfaces() -> Iterator[tuple[Finding, dict[str, Any]]]:
            records = (
                iter_download_surfaces(report) if type(report) is JournalCommandReport
                else download_surfaces(report)
            )
            for finding, descriptor in records:
                if not (first_party_only and _is_noise(finding)):
                    surface_counts[0] += 1
                    surface_counts[1] += descriptor.get("certainty") in {"strong_signal", "confirmed"}
                    yield finding, descriptor

        surfaces = heapq.nsmallest(15, selected_surfaces(), key=_download_surface_sort_key)
    except Exception:
        surfaces = []
    if surfaces:
        n_conf = surface_counts[1]
        n_poss = surface_counts[0] - n_conf
        console.print()
        console.print(f"[bold magenta]Download Surfaces[/bold magenta]  "
                      f"[dim]— {n_conf} strong static signals ● · {n_poss} possible ○ "
                      f"(runtime delivery and security impact unverified)[/dim]")
        dtable = Table(box=box.SIMPLE_HEAD, show_header=True, header_style="bold",
                       expand=False, pad_edge=False, padding=(0, 1))
        dtable.add_column("Review target", no_wrap=True)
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
            confirmed = d.get("certainty") in {"strong_signal", "confirmed"}
            clr = _SEV_COLOR.get(d.get("risk_severity", "low"), "white")
            mark = "●" if confirmed else "[dim]○[/dim]"
            risk = f"{mark} [{clr}]{risk_label(d['primary_risk'])}[/{clr}]" if confirmed \
                else f"{mark} [dim]{risk_label(d['primary_risk'])}[/dim]"
            ep = escape(f.extracted_value or "?")
            params = escape(", ".join(p for ps in d.get("params", {}).values() for p in ps) or "—")
            dtable.add_row(risk, ep, params, _HINT.get(d["primary_risk"], ""),
                           style=None if confirmed else "dim")
        console.print(dtable)
        if surface_counts[0] > 15:
            console.print(f"  [dim]… and {surface_counts[0] - 15} more download surface(s)[/dim]")

    if show_chains:
        try:
            from bundleInspector.reporter.chain_view import build_chains, render_chains
            chains = build_chains(report, first_party_only=first_party_only)
            if chains:
                console.print(render_chains(chains, report), markup=False)
            else:
                console.print("\n[dim]No source-to-sink chains found.[/dim]")
        except Exception as e:  # a presentation-layer error must never fail the scan
            logger.warning("chain_view_error", error=str(e))


_SEV_COLOR = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "green", "info": "white"}
_SEV_ABBR = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}


_MAX_COVERAGE_CODES_SHOWN = 4


def _coverage_cell(completeness: Any) -> str:
    """Console cell for the additive coverage signal (CMP-03).

    ``completeness.status`` stays the report contract; this cell separates real coverage loss from
    analysis notes (uncertainty recorded while every affected item is still reported).
    """
    signal = coverage_signal(completeness)
    threshold = confidence_threshold_summary(completeness)
    if signal.state == "complete":
        # The confidence-threshold notes have their own row: their findings were removed on
        # purpose and are not "still reported".
        notes = signal.note_issue_count - (threshold.issue_count if threshold is not None else 0)
        if notes <= 0:
            return "[green]complete[/green]"
        return (
            f"[green]complete[/green]  [dim]· {notes} analysis note{'s' if notes != 1 else ''} "
            "(recorded uncertainty; affected items are still reported)[/dim]"
        )
    if not signal.loss_issue_count:
        return f"[yellow]coverage loss[/yellow]  [dim]· analysis status {escape(signal.status)}[/dim]"
    shown = list(signal.loss_codes[:_MAX_COVERAGE_CODES_SHOWN])
    if len(signal.loss_codes) > _MAX_COVERAGE_CODES_SHOWN:
        shown.append(f"+{len(signal.loss_codes) - _MAX_COVERAGE_CODES_SHOWN} more")
    losses = signal.loss_issue_count
    cell = (
        f"[yellow]coverage loss[/yellow]  [dim]· {losses} issue{'s' if losses != 1 else ''}: "
        f"{escape(', '.join(shown))}[/dim]"
    )
    if signal.note_issue_count:
        cell += f"  [dim]· {signal.note_issue_count} analysis note(s)[/dim]"
    return cell


def _apply_legacy_masking_notice(report: Report | JournalCommandReport) -> str | None:
    """Attach the OUT-01 legacy-masking warning to the report that will be rendered."""
    if type(report) is JournalCommandReport:
        return apply_legacy_masking_warning(report.header, report.rows)
    return apply_legacy_masking_warning(cast(Report, report))


def _print_legacy_masking_warning(warning: str | None) -> None:
    """Print the legacy-masking warning; shown even in quiet mode because it concerns exposure."""
    if warning:
        console.print(f"[yellow]⚠ {escape(warning)}[/yellow]")


def _console_risk_order_key(finding: Finding) -> tuple[int, int, float]:
    """Console "highest risk first" order: actionable before noise, then effective tier, then score.

    The effective tier leads so the ranking follows the risk tiers even for reports whose stored
    scores predate tier-banded scoring; within a tier the effective score breaks ties. A finding
    without a tier sorts after every tiered finding of the same noise class.
    """
    tier = finding_effective_risk_tier(finding)
    tier_rank = _RISK_TIER_ORDER.index(tier) if tier in _RISK_TIER_ORDER else len(_RISK_TIER_ORDER)
    return (
        1 if finding_is_noise(finding) else 0,
        tier_rank,
        -finding_effective_risk_score(finding),
    )


def _finding_display_location(finding: Finding) -> tuple[str, int]:
    """File name and line shown for a finding: the strongest copy of analysed-once content.

    Byte-identical files are analysed once under one representative location; the context
    filter records the strongest location (a non-test copy when one exists) on each finding
    (FIX-C2). Every copy has the same bytes, so the line is the same in each copy."""
    ev = finding.evidence
    url, line = ev.reported_location if ev else ("", 0)
    md = finding.metadata if isinstance(finding.metadata, dict) else {}
    strongest = md.get(STRONGEST_CONTENT_LOCATION_METADATA_KEY)
    if isinstance(strongest, str) and strongest and not (ev and ev.original_file_url):
        url = strongest
    return (url.rsplit("/", 1)[-1] if url else "?"), line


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
    base, line = _finding_display_location(finding)
    loc = escape(f"{base}:{line}")

    title = escape((finding.title or "").replace(" -> ", " → "))
    value = escape((finding.extracted_value or "").replace(" -> ", " → "))
    cell = title
    if value and value.lower() not in title.lower():   # only append value when it adds info
        cell = f"{title}  [dim]· {value if len(value) <= 32 else value[:31] + '…'}[/dim]"

    md = finding.metadata if isinstance(finding.metadata, dict) else {}
    dl = md.get("download_surface")
    if isinstance(dl, dict):                        # file-download surface -- high-value
        if dl.get("certainty") in {"strong_signal", "confirmed"}:
            cell += f"  [magenta]▾ download review: {escape(risk_label(dl.get('primary_risk', '')))}[/magenta]"
        else:
            cell += "  [dim magenta]▾ download? verify[/dim magenta]"
    if md.get("confirmed"):
        cell = f"[green]static flow[/green] {cell}"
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
    location, line = _finding_display_location(finding)
    value = finding.extracted_value or ""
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
    type=click.Path(exists=True, dir_okay=False),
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
    type=click.Path(exists=True, dir_okay=False),
    help="Load custom regex rules from JSON/YAML",
)
@click.option(
    "--fail-on",
    "fail_on",
    type=click.Choice(["info", "low", "medium", "high", "critical"], case_sensitive=False),
    help=_FAIL_ON_HELP,
)
@click.option(
    "--fail-on-tier",
    "fail_on_tier",
    type=click.Choice(list(_FAIL_ON_TIER_CHOICES), case_sensitive=False),
    help=_FAIL_ON_TIER_HELP,
)
@click.option(
    "--chains",
    is_flag=True,
    default=False,
    help="After the findings, print unified DOM/stored-XSS ATTACK CHAINS "
         "(sink indicator + static dataflow + upload correlation grouped per sink; impact unverified).",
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
@performance_receipt_options
@report_source_session()
@click.option("--base-url", metavar="URL", help="Document URL for resolving paths in local JavaScript.")
@click.option(
    "--bounded-first-party",
    is_flag=True,
    help="Apply crawler.max_file_size to the local input files as well "
         "(crawler.first_party_unbounded: false). By default local input is collected up to the storage ceiling.",
)
def analyze(
    ctx: click.Context,
    paths: tuple[str],
    base_url: str | None,
    bounded_first_party: bool,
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
    fail_on_tier: str | None,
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

    if base_url is not None:
        try:
            config.parser.local_base_url = base_url
        except ValueError as exc:
            raise click.BadParameter("expected an absolute HTTP(S) page URL", param_hint="--base-url") from exc
    if bounded_first_party:
        config.crawler.first_party_unbounded = False
    config.performance.execution = automatic_execution(
        config,
        input_sizes=local_input_sizes(paths, recursive=recursive, include_json=include_json),
    )
    quiet = config.quiet
    verbose = config.verbose
    debug = config.log_level == LogLevel.DEBUG
    format = config.output.format.value
    output = str(config.output.output_file) if config.output.output_file else None
    _configure_cli_logging(debug=debug, verbose=verbose, quiet=quiet)
    _configure_report_spools(config.temp_dir or config.cache_dir)

    if not quiet and not no_banner:
        print_banner()
    _check_worker_memory_settings(config, quiet=quiet)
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

    try:
        reporter = _build_reporter(config)
        with journal_command_output(_command_can_retain_journal(config, reporter) and not chains):
            report = asyncio.run(_run_local_analysis(
                paths=list(paths),
                recursive=recursive,
                include_json=include_json,
                verbose=verbose,
                debug=debug,
                quiet=quiet,
                config=config,
                retain_asset_bodies=_reporter_requires_asset_bodies(config, reporter),
            ))
        record_analysis_terminal(report)

        with observe_cli_output():
            masking_warning = _apply_legacy_masking_notice(report)
            output_path = _resolve_output_path(
                config=config,
                explicit_output=output,
                default_basename="bundleInspector_local_report",
            )

            if type(report) is not JournalCommandReport:
                finalize_report_for_output(cast(Report, report))
            if config.performance.execution == "isolated" and type(reporter) in (
                JSONReporter, SARIFReporter, DashboardReporter,
            ):
                _publish_streaming_output(reporter, report, output_path, config)
            else:
                with measured_span("output"):
                    ordinary = report.materialize() if type(report) is JournalCommandReport else cast(Report, report)
                    content = reporter.generate(_apply_output_filters(ordinary, config))
                with measured_span("commit"):
                    atomic_publish_text(output_path, content)

        if not quiet:
            _print_summary(report, show_chains=chains, first_party_only=first_party_only)
            console.print(f"\n[green]Report saved to: {output_path}[/green]")
        _print_legacy_masking_warning(masking_warning)

        # Generate wordlist
        if wordlist:
            _generate_wordlist(report, wordlist, output_path, quiet)

        # Generate API map
        if api_map:
            _generate_api_map(report, output_path, quiet)

        # CI gates: exit 2 if findings meet the severity and/or effective-tier threshold.
        _apply_ci_gates(report, fail_on, fail_on_tier)

    except KeyboardInterrupt:
        record_cli_failure("cancelled")
        console.print("\n[yellow]Analysis cancelled[/yellow]")
        sys.exit(1)
    except Exception as e:
        record_cli_failure("failed")
        console.print(f"\n[red]Error: {e}[/red]")
        if verbose:
            raise
        sys.exit(1)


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


@observe_local_analysis
@shares_workers
async def _run_local_analysis(
    paths: list[str],
    recursive: bool,
    include_json: bool,
    verbose: bool,
    quiet: bool,
    debug: bool = False,
    config: Config | None = None,
    *,
    retain_asset_bodies: bool = True,
) -> Report | JournalCommandReport:
    """Run local file analysis with progress tracking."""
    import uuid
    from datetime import datetime, timezone

    from bundleInspector.classifier.risk_model import RiskClassifier
    from bundleInspector.core.dedup import SOURCE_ALIAS_URLS_METADATA_KEY, source_alias_urls
    from bundleInspector.core.source_limits import AstStorageLimit
    from bundleInspector.correlator.cross_module_taint import (
        FLOW_COUNT_STATE_KEY,
        SUMMARY_STATE_KEY,
        CrossModuleSummaries,
        analyzed_files,
        is_cross_module_flow,
        new_cross_module_flows,
    )
    from bundleInspector.correlator.graph import Correlator
    from bundleInspector.correlator.member_path_linker import (
        MemberPathApplier,
        plan_member_path_links,
    )
    from bundleInspector.correlator.module_export_linker import (
        MODULE_EXPORT_STATE_KEY,
        LinkApplier,
        ModuleExportSummaries,
        plan_module_export_links,
    )
    from bundleInspector.normalizer.beautify import Beautifier, NormalizationLevel
    from bundleInspector.normalizer.line_mapping import LineMapper
    from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver
    from bundleInspector.parser.ir_builder import IRBuilder
    from bundleInspector.parser.js_parser import JSParser
    from bundleInspector.rules.base import AnalysisContext
    from bundleInspector.storage.analysis_finding_journal import JournalFindings
    from bundleInspector.storage.artifact_store import ArtifactStore
    from bundleInspector.storage.ast_json import ast_json_sha256
    from bundleInspector.storage.finding_store import (
        CheckpointSizeLimitError,
        FindingStore,
        store_finding_copies,
        supports_analysis_finding_journal,
        supports_journal_report_storage,
        supports_report_source_reader,
    )
    from bundleInspector.storage.models import (
        AnalysisCompleteness,
        CompletenessIssue,
        CompletenessStatus,
        PipelineCheckpoint,
        Report,
        ReportSummary,
    )
    from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
    from bundleInspector.storage.sourcemap_reference import (
        ParsedSourceMapReference,
        SourceMapReference,
        SourceMapUnavailable,
    )

    start_time = datetime.now(timezone.utc)
    if type(retain_asset_bodies) is not bool:
        raise ValueError("retain_asset_bodies must be boolean")
    analysis_config = config or Config()
    isolated_execution = analysis_config.performance.execution == "isolated"
    source_references: dict[str, SourceReference] = {}
    sourcemap_references: dict[str, SourceMapReference] = {}
    analysis_config.ensure_dirs()
    analysis_config.job_id = analysis_config.job_id or str(uuid.uuid4())
    local_job_id = analysis_config.job_id
    if local_job_id is None:  # Defensive narrowing for externally supplied Config subclasses.
        raise ValueError("local analysis job_id is unavailable")
    with measured_span("init"):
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
            bind_local_identity(analysis_config, resume_signature)
            record_local_terminal("collection", "not_started", only_if_unset=True)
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
        return (
            ArtifactStore(job_root / "artifacts"),
            FindingStore(
                job_root, stream_reports=isolated_execution,
                **({
                    "report_package_max_bytes": analysis_config.performance.report_package_quota_mib * 1024 * 1024,
                } if isolated_execution and analysis_config.performance.report_package_enabled else {}),
            ),
            owned,
        )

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

    defer_report_sources = (
        not retain_asset_bodies and isolated_execution and artifact_store is not None
        and supports_report_source_reader(finding_store)
    )
    finding_journal = (
        await finding_store.create_analysis_finding_journal(local_job_id)
        if supports_analysis_finding_journal(finding_store)
        else None
    )
    restored_findings: Sequence[Finding] | None = None

    bind_local_identity(analysis_config, resume_signature)
    local_stage_order = ["", "collect", "normalize", "parse", "analyze"]
    checkpoint_snapshot: PipelineCheckpoint | None = None
    # Serial within this local checkpoint lineage, not the checkpoint schema version.
    # An accepted legacy snapshot has no known serial and must not be reset to zero.
    checkpoint_generation: int | None = 0
    # Local checkpoints that could not be stored (`_record_local_checkpoint_failure`).
    checkpoint_failures = 0
    retry_barriers: set[str] = set()
    completeness_issues: list[CompletenessIssue] = []
    rehydrated_issue_keys: set[tuple[str, str, str]] = set()
    # F-05: local input is first-party; it is collected up to the storage ceiling unless
    # `--bounded-first-party` (crawler.first_party_unbounded = false) keeps max_file_size.
    local_limits = CollectionLimitPolicy.for_local(analysis_config.crawler)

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
                        adopted = dict(details)
                        if adopted.get(COVERAGE_PRESERVED_KEY) is True:
                            # The restored occurrences carried no flag; a replay cannot upgrade
                            # them to preserved coverage.
                            adopted[COVERAGE_PRESERVED_KEY] = False
                        issue.details = adopted
                        return
                else:
                    issue.affected_count += affected_count
                # CMP-01: a merged issue preserves coverage only if every occurrence did.
                if (
                    issue.details.get(COVERAGE_PRESERVED_KEY) is True
                    and not merge_coverage_preserved(issue.details, details)
                ):
                    issue.details = {**issue.details, COVERAGE_PRESERVED_KEY: False}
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
            code, message = analysis_event_issue(event)
            _add_issue(
                code,
                "analyze",
                message,
                retryable=False,
                details=event,
            )
        return normalized

    # Cross-module DOM flows (TNT-08): the summary every analyzed file hands back with its
    # findings. Kept in each checkpoint, so a resumed job links the files it does not re-analyze.
    cross_module_summaries = CrossModuleSummaries()
    # Linked flows among the findings of this run (recorded in every later checkpoint).
    cross_module_linked = 0
    # Keyword through which an isolated executor accepts the callback that receives the
    # cross-module summary of each worker result.
    cross_module_summary_option = "record_cross_module_summary"
    # Bundler module exports (F02-5): each analyzed file's summary, kept in each checkpoint and
    # linked across chunks before correlation.
    module_export_summaries = ModuleExportSummaries()
    module_export_summary_option = "record_module_export_summary"

    def _link_module_exports(
        findings: list[Finding] | JournalFindings,
    ) -> list[Finding] | JournalFindings:
        """Resolve module-export references across the analyzed files, before correlation.

        A journal is transformed into its next generation, a list in place; linking findings a
        resumed job restored again changes nothing.
        """
        if not len(module_export_summaries):
            return findings
        plan = plan_module_export_links(module_export_summaries)
        if plan.rewrites:
            applier = LinkApplier(plan)
            if type(findings) is JournalFindings:
                from bundleInspector.correlator.journal import transform_journal

                findings = transform_journal(findings, applier)
            else:
                for finding in findings:
                    applier(finding)
        _promote_analysis_events(list(plan.events))
        return findings

    def _link_member_paths(
        findings: list[Finding] | JournalFindings,
    ) -> list[Finding] | JournalFindings:
        """Resolve global member paths across the analyzed files, after module exports.

        Local files share a global namespace only as the scripts of the page ``--base-url``
        names (F-03 §9.1 item 4): only then do their link summaries carry member-path summaries,
        so without ``--base-url`` nothing is linked. A journal is transformed into its next
        generation, a list in place; linking findings a resumed job restored again changes
        nothing.
        """
        if not len(module_export_summaries):
            return findings
        plan = plan_member_path_links(module_export_summaries.to_state())
        if plan.rewrites or plan.readers:
            applier = MemberPathApplier(plan)
            if type(findings) is JournalFindings:
                from bundleInspector.correlator.journal import transform_journal

                findings = transform_journal(findings, applier)
            else:
                for finding in findings:
                    applier(finding)
        _promote_analysis_events(list(plan.events))
        return findings

    async def _link_cross_module_flows(findings: list[Finding] | JournalFindings) -> None:
        """Append the DOM flows that connect two analyzed ES modules, before correlation.

        Only the summaries the analysis of each file produced are linked (this run's, and the
        checkpointed ones of files a resumed job did not analyze again); nothing is parsed or
        analyzed here.
        """
        nonlocal cross_module_linked
        files = analyzed_files(assets or ())
        min_confidence = analysis_config.rules.min_confidence
        if type(findings) is JournalFindings:
            from bundleInspector.core.resource_admission import settled_io

            flows, events = await settled_io(
                new_cross_module_flows,
                findings,
                cross_module_summaries,
                files,
                min_confidence=min_confidence,
            )
            if flows:
                await settled_io(findings.extend, flows)
        else:
            flows, events = new_cross_module_flows(
                findings, cross_module_summaries, files, min_confidence=min_confidence
            )
            findings.extend(flows)
        cross_module_linked = len(flows)
        _promote_analysis_events(events)

    async def _without_cross_module_flows(checkpoint: PipelineCheckpoint) -> PipelineCheckpoint:
        """A restored checkpoint without the flows an earlier run linked across modules.

        Linked flows are derived from the per-file results and are linked again before
        correlation. Restored findings are the per-file results alone, which is what every
        consumer of a restored checkpoint expects (the isolated executor verifies their
        per-asset counts).
        """
        nonlocal restored_findings
        kept = [finding for finding in checkpoint.findings if not is_cross_module_flow(finding)]
        if len(kept) != len(checkpoint.findings):
            checkpoint = checkpoint.model_copy(update={"findings": kept})
        linked = checkpoint.stage_state.get(FLOW_COUNT_STATE_KEY)
        if (
            type(restored_findings) is JournalFindings
            and finding_journal is not None
            and type(linked) is int
            and linked > 0
        ):
            from bundleInspector.core.resource_admission import settled_io

            journaled = restored_findings
            per_file = JournalFindings(finding_journal)
            await settled_io(
                per_file.extend,
                (finding for finding in journaled if not is_cross_module_flow(finding)),
            )
            restored_findings = per_file
            checkpoint = checkpoint.model_copy(update={"finding_blocks": list(per_file.blocks)})
        return checkpoint

    def _resolve_rehydrated_issue(code: str, stage: str, message: str) -> None:
        """Retire one historical failure only after its operation succeeds again."""
        key = (code, stage, message)
        if key not in rehydrated_issue_keys:
            return
        completeness_issues[:] = [
            issue for issue in completeness_issues
            if (issue.code, issue.stage, issue.message) != key
        ]
        rehydrated_issue_keys.remove(key)

    def _fold_journal_degradation() -> bool:
        # Findings the analysis journal stored by R2-01b's rule (record limit), as in the scan.
        from bundleInspector.core.report_budget import journal_degradation_issues
        from bundleInspector.storage.analysis_finding_journal import AnalysisFindingDegradation

        drain = getattr(finding_store, "drain_analysis_finding_degradation", None)
        degradation = drain() if callable(drain) else None
        if type(degradation) is not AnalysisFindingDegradation:
            return False
        for issue in journal_degradation_issues(degradation):
            _add_issue(
                issue["code"], issue["stage"], issue["message"], retryable=issue["retryable"],
                affected_count=issue["affected_count"], details=issue["details"],
            )
        return True

    def _completeness() -> AnalysisCompleteness:
        _fold_journal_degradation()
        issues = [issue for issue in completeness_issues if issue.code != BYPASS_NOTE_CODE]
        # A restored note is the bypass baseline of the restored collection; the ledger
        # replaces (never adds to) its baseline, so building this view again cannot double count.
        for restored in completeness_issues:
            if restored.code == BYPASS_NOTE_CODE:
                local_limits.ledger.restore(restored.details)
        bypass_details = local_limits.ledger.note_details()
        if bypass_details is not None:
            issues.append(CompletenessIssue(
                code=BYPASS_NOTE_CODE,
                stage="collect",
                message="First-party local input was collected beyond the default size limit",
                retryable=False,
                affected_count=1,
                details=bypass_details,
            ))
        return AnalysisCompleteness(
            # The confidence-threshold note informs; it makes no analysis partial (R3-06).
            status=(
                CompletenessStatus.PARTIAL if status_issues(issues)
                else CompletenessStatus.COMPLETE
            ),
            issues=issues,
        )

    def _checkpoint_stage(stage: str) -> str:
        candidates = [stage, *retry_barriers]
        return min(candidates, key=local_stage_order.index)

    def _release_source(asset: JSAsset) -> None:
        if isolated_execution and artifact_store is not None:
            source_references[asset.id] = SourceReference.from_asset(asset)
            asset.content = b""

    async def _materialize_source(asset: JSAsset) -> None:
        reference = source_references.get(asset.id)
        if reference is not None:
            if artifact_store is None:
                raise SourceUnavailable()
            asset.content = await reference.load(artifact_store, asset)
            del source_references[asset.id]

    def _release_sourcemap(asset: JSAsset) -> None:
        if isolated_execution and artifact_store is not None and asset.sourcemap_content:
            reference = SourceMapReference.from_asset(asset)
            sourcemap_references[asset.id] = reference
            asset.sourcemap_content = None
            parsed_map = sourcemaps.get(asset.id)
            if isinstance(parsed_map, SourceMapInfo):
                parsed_reference = ParsedSourceMapReference.from_info(reference, parsed_map)
                if parsed_reference is not None:
                    sourcemaps[asset.id] = parsed_reference

    async def _materialize_sourcemap(asset: JSAsset) -> None:
        reference = sourcemap_references.get(asset.id)
        if reference is not None:
            if artifact_store is None:
                raise SourceMapUnavailable()
            asset.sourcemap_content = await reference.load(artifact_store, asset)
            del sourcemap_references[asset.id]

    async def _store_asset(asset: JSAsset, *, stage: str) -> bool:
        if not artifact_store:
            return True
        persisted_bodies = PersistedBodyFallback() if isolated_execution else None
        try:
            reference = source_references.get(asset.id)
            if reference is None:
                stored_asset = asset
                source_body = asset.content
                await artifact_store.store_js(source_body, asset.url)
                if persisted_bodies is not None:
                    persisted_bodies.remember_source(asset, source_body)
            else:
                # Metadata writes still prove the actual source binding. Never
                # pass a body-free descriptor to store_js/store_asset_meta.
                stored_asset = asset.model_copy(update={
                    "content": await reference.load(artifact_store, asset),
                })
            if asset.sourcemap_content:
                map_body, map_js_hash = asset.sourcemap_content, asset.content_hash
                asset.sourcemap_hash = await artifact_store.store_sourcemap(
                    map_body,
                    map_js_hash,
                )
                stored_asset.sourcemap_hash = asset.sourcemap_hash
                if persisted_bodies is not None:
                    persisted_bodies.remember_map(asset, map_body, map_js_hash)
            elif asset.id in sourcemap_references:
                # Preserve the source-map durability check without keeping its
                # raw bytes or rewriting them for every metadata update.
                await sourcemap_references[asset.id].load(artifact_store, asset)
            await artifact_store.store_asset_meta(stored_asset)
            if reference is None:
                _release_source(asset)
            _release_sourcemap(asset)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            if persisted_bodies is not None and not isinstance(e, MemoryError):
                persisted_bodies.release(asset, source_references, sourcemap_references)
            logger.warning("local_asset_store_error", url=asset.url[:100], error=str(e))
            _add_issue(
                "asset_persistence_failed",
                stage,
                f"Artifact persistence failed for {asset.url}",
                retryable=True,
            )
            return False
        _resolve_rehydrated_issue(
            "asset_persistence_failed", stage, f"Artifact persistence failed for {asset.url}",
        )
        return True

    async def _store_ast(asset: JSAsset, ast: dict[str, Any]) -> bool:
        if not artifact_store:
            asset.ast_hash = ast_json_sha256(ast)[:16]
            return True
        try:
            asset.ast_hash = await artifact_store.store_ast(ast, asset.content_hash)
        except AstStorageLimit:
            _add_issue(AstStorageLimit.code, "parse", AstStorageLimit.message,
                       retryable=False, details={"coverage_preserved": True})
            return False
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
        _resolve_rehydrated_issue(
            "ast_persistence_failed", "parse", f"AST persistence failed for {asset.url}",
        )
        return True

    async def _store_report(
        report: Report, *, findings: Sequence[Finding] | None = None,
    ) -> bool:
        if not finding_store:
            return False

        journal_storage = (
            type(findings) is JournalFindings
            and supports_journal_report_storage(finding_store)
        )
        if findings is not None and not journal_storage:
            report.findings = list(findings)

        finding_batch_size = 16

        def _finding_batches() -> Iterator[list[Finding]]:
            if journal_storage:
                finding_rows = iter(cast(JournalFindings, findings))
                while finding_batch := list(islice(finding_rows, finding_batch_size)):
                    yield finding_batch
                    del finding_batch
            else:
                for offset in range(0, len(report.findings), finding_batch_size):
                    yield report.findings[offset : offset + finding_batch_size]

        for finding_batch in _finding_batches():
            for finding, error in await store_finding_copies(finding_store, finding_batch):
                if isinstance(error, (AtomicCommitError, UnsafePathError)):
                    raise error
                logger.warning("local_finding_store_error", finding_id=finding.id, error=str(error))
            del finding_batch
        try:
            if defer_report_sources:
                from bundleInspector.storage.report_source_reader import ReportSourceReader

                assert artifact_store is not None
                reader = ReportSourceReader(
                    report, artifact_store, source_references=source_references.values(),
                )
                register_report_sources(report, reader)
                if journal_storage:
                    assert type(findings) is JournalFindings
                    await finding_store.store_journal_report(report, findings, source_reader=reader)
                else:
                    await finding_store.store_report(report, source_reader=reader)
            elif journal_storage:
                assert type(findings) is JournalFindings
                await finding_store.store_journal_report(report, findings)
            else:
                await finding_store.store_report(report)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("local_report_store_error", report_id=report.id, error=str(e))
            return False
        return True

    def _local_stage_at_least(stage: str, target: str) -> bool:
        try:
            return local_stage_order.index(stage) >= local_stage_order.index(target)
        except ValueError:
            return False

    async def _load_local_checkpoint() -> PipelineCheckpoint | None:
        nonlocal checkpoint_snapshot, checkpoint_generation, restored_findings
        if not analysis_config.resume or not finding_store:
            return None
        try:
            checkpoint = (
                await finding_store.get_checkpoint(referenced_findings=True)
                if finding_journal is not None else await finding_store.get_checkpoint()
            )
            if checkpoint is not None and checkpoint_matches_resume_signature(
                checkpoint,
                expected_job_id=local_job_id,
                seed_urls=paths,
                expected_signature=resume_signature,
            ):
                if finding_journal is not None:
                    restored_findings = await finding_store.get_checkpoint_findings(checkpoint)
                checkpoint = await _without_cross_module_flows(checkpoint)
                cross_module_summaries.restore(checkpoint.stage_state.get(SUMMARY_STATE_KEY))
                module_export_summaries.restore(checkpoint.stage_state.get(MODULE_EXPORT_STATE_KEY))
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
                stored_generation = checkpoint.stage_state.get("local_checkpoint_generation")
                checkpoint_generation = (
                    stored_generation
                    if type(stored_generation) is int and stored_generation > 0
                    else None
                )
                record_local_checkpoint(checkpoint_generation)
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
        findings: Sequence[Finding] | None = None,
        line_mappers_map: dict[str, Any] | None = None,
        stage_state: dict[str, Any] | None = None,
        terminal_analysis_snapshot: (
            TerminalAnalysisPublicationSnapshotV1 | TerminalAnalysisPublicationSnapshotV2 | None
        ) = None,
    ) -> bool:
        nonlocal checkpoint_snapshot, checkpoint_generation
        if not finding_store:
            return False
        previous = checkpoint_snapshot
        merged_state = dict(previous.stage_state) if previous else {}
        merged_state.update(stage_state or {})
        generation = checkpoint_generation + 1 if checkpoint_generation is not None else None
        merged_state["local_checkpoint_generation"] = generation
        if len(cross_module_summaries):
            merged_state[SUMMARY_STATE_KEY] = cross_module_summaries.to_state()
        else:
            merged_state.pop(SUMMARY_STATE_KEY, None)
        if len(module_export_summaries):
            merged_state[MODULE_EXPORT_STATE_KEY] = module_export_summaries.to_state()
        else:
            merged_state.pop(MODULE_EXPORT_STATE_KEY, None)
        if cross_module_linked:
            merged_state[FLOW_COUNT_STATE_KEY] = cross_module_linked
        else:
            merged_state.pop(FLOW_COUNT_STATE_KEY, None)
        if assets is not None:
            merged_state["local_asset_metadata"] = [
                asset.model_dump(
                    mode="json",
                    exclude={"content", "sourcemap_content"},
                    exclude_computed_fields=True,
                )
                for asset in assets
            ]
        terminal_referenced = type(terminal_analysis_snapshot) is TerminalAnalysisPublicationSnapshotV2
        referenced = terminal_referenced or terminal_analysis_snapshot is None and (
            type(findings) is JournalFindings
            or (findings is None and previous is not None and previous.schema_version in (3, 4))
        )
        finding_blocks = (
            list(terminal_analysis_snapshot.finding_blocks)
            if type(terminal_analysis_snapshot) is TerminalAnalysisPublicationSnapshotV2
            else list(findings.blocks) if type(findings) is JournalFindings
            else list(previous.finding_blocks) if referenced and previous else []
        ) if referenced else []
        checkpoint = PipelineCheckpoint(
            schema_version=(4 if terminal_referenced else 3 if referenced
                            else 2 if terminal_analysis_snapshot is not None else 1),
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
            findings=[] if referenced else (
                list(findings) if findings is not None
                else list(previous.findings) if previous else []
            ),
            finding_blocks=finding_blocks,
            stage_state=build_stage_state_with_resume_signature(
                merged_state,
                resume_signature,
            ),
            completeness=(
                terminal_analysis_snapshot.completeness.model_copy(deep=True)
                if terminal_analysis_snapshot is not None else _completeness()
            ),
            terminal_analysis_snapshot=terminal_analysis_snapshot,
        )
        stored = True
        try:
            with observe_local_checkpoint(generation):
                await finding_store.store_checkpoint(checkpoint)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as error:
            # R4-01, as in core.orchestrator: a checkpoint that cannot be stored (for example one
            # over the checkpoint envelope limit) costs resumability, never the analysis. The
            # stored checkpoint stays the resume point; the unstored one is still the merge base
            # of the next, so the next checkpoint that can be stored is complete.
            stored = False
            _record_local_checkpoint_failure(stage, error)
            # Durable generations advance only with a stored checkpoint: the next attempt reuses
            # this number, and the merge base carries the durable one.
            checkpoint = checkpoint.model_copy(update={"stage_state": {
                **checkpoint.stage_state, "local_checkpoint_generation": checkpoint_generation,
            }})
        checkpoint_snapshot = checkpoint
        if stored:
            checkpoint_generation = generation
        return stored

    def _record_local_checkpoint_failure(stage: str, error: Exception) -> None:
        from bundleInspector.storage.analysis_finding_journal import AnalysisFindingLimitError
        from bundleInspector.storage.report_record_spool import SpoolLimitError

        nonlocal checkpoint_failures
        checkpoint_failures += 1
        # Over the checkpoint envelope limit, or a terminal record over the record limit or a quota.
        size_limit = isinstance(error, (CheckpointSizeLimitError, SpoolLimitError, AnalysisFindingLimitError))
        # The identity of the failure (its type, never its message); a merged issue keeps the first.
        details: dict[str, Any] = {
            "reason": "size_limit" if size_limit else "store_error",
            "error_type": type(error).__name__,
        }
        if isinstance(error, CheckpointSizeLimitError):
            details["envelope_bytes"] = error.envelope_bytes
            details["max_bytes"] = error.max_bytes
        _add_issue(
            CHECKPOINT_PERSISTENCE_FAILED_CODE,
            _checkpoint_stage(stage) or "crawl",
            "A pipeline checkpoint could not be stored; a resume repeats the work done since the "
            "last stored checkpoint",
            retryable=False,
            details=details,
        )

    async def _publish_scheduled_checkpoint(
        schedule: DurableCheckpointSchedule,
        stage: str,
        *,
        assets: list[JSAsset],
        findings: Sequence[Finding] | None = None,
        line_mappers_map: dict[str, Any] | None = None,
        stage_state: dict[str, Any] | None = None,
        force: bool = False,
    ) -> bool:
        if not force and not schedule.publication_due:
            return False
        failures = checkpoint_failures
        stored = await _store_local_checkpoint(
            stage,
            assets=assets,
            findings=findings,
            line_mappers_map=line_mappers_map,
            stage_state=stage_state,
        )
        # A checkpoint that could not be stored was handled (disclosed); the next boundary
        # publishes the then-current state.
        if (stored or checkpoint_failures != failures) and schedule.has_unpublished_progress:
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
            _release_source(asset)
            _release_sourcemap(asset)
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
            with measured_span("ir"):
                irs.append(IRBuilder.from_parser_config(analysis_config.parser).build(ast, asset.url, asset.content_hash))
        return irs

    checkpoint = await _load_local_checkpoint()

    # Collect local files
    collector = LocalCollector(
        recursive=recursive,
        include_json=include_json,
        include_source_maps=analysis_config.parser.resolve_sourcemaps,
        max_file_size_mb=analysis_config.crawler.max_file_size / (1024 * 1024),
        limits=local_limits,
    )

    line_mappers = {}
    sourcemaps: dict[str, SourceMapInfo | ParsedSourceMapReference] = {}
    assets: list[JSAsset] | None = None
    collect_schedule = DurableCheckpointSchedule.for_performance(analysis_config.performance)
    collected_asset_keys: set[str] = set()
    if checkpoint and _local_stage_at_least(checkpoint.stage, "collect"):
        assets = await _restore_assets_from_checkpoint(checkpoint)
        if assets is not None:
            record_local_terminal("collection", "not_started", only_if_unset=True)
            for restored_asset in assets:
                if isolated_execution and current_collector() is not None:
                    # Observation hashes actual admitted bytes. Do not report an
                    # evicted marker as an empty input on an observed resume.
                    await _materialize_source(restored_asset)
                record_local_asset(restored_asset, "admitted")
                if isolated_execution and restored_asset.id not in source_references:
                    _release_source(restored_asset)
            stored_collected_keys = checkpoint.stage_state.get("collect_complete_assets", [])
            if isinstance(stored_collected_keys, list):
                known_asset_keys = {_asset_key(asset) for asset in assets}
                collected_asset_keys.update(
                    key for key in stored_collected_keys
                    if isinstance(key, str) and key in known_asset_keys
                )
            repaired_collection = False
            for restored_asset in assets:
                issue_key = (
                    "asset_persistence_failed", "collect",
                    f"Artifact persistence failed for {restored_asset.url}",
                )
                if issue_key not in rehydrated_issue_keys:
                    continue
                # A checkpoint may have inline metadata even when its metadata
                # artifact write failed. Restoring its body alone does not prove
                # durable collection. Check the original source too: a newer
                # normalized derivative cannot stand in for a lost raw artifact.
                try:
                    original_available = (
                        artifact_store is not None
                        and await artifact_store.get_js(restored_asset.content_hash) is not None
                    )
                except (AtomicCommitError, UnsafePathError):
                    raise
                except Exception:
                    original_available = False
                if original_available and await _store_asset(restored_asset, stage="collect"):
                    collected_asset_keys.add(_asset_key(restored_asset))
                    repaired_collection = True
                else:
                    retry_barriers.add("collect")
            if repaired_collection:
                await _store_local_checkpoint(
                    checkpoint.stage, assets=assets,
                    stage_state={"collect_complete_assets": sorted(collected_asset_keys)},
                )
        if assets is None:
            logger.warning(
                "local_checkpoint_artifact_restore_failed",
                job_id=analysis_config.job_id,
            )
            checkpoint = None
            checkpoint_snapshot = None
            restored_findings = None
            source_references.clear()
            sourcemap_references.clear()
            completeness_issues.clear()
            rehydrated_issue_keys.clear()
            retry_barriers.clear()
    if assets is None:
        assets = []
        # A fresh collection counts every bypass again: a restored note no longer applies.
        completeness_issues[:] = [
            issue for issue in completeness_issues if issue.code != BYPASS_NOTE_CODE
        ]
        local_limits.ledger.restore({})
        local_paths: list[str | Path] = list(paths)
        collected_assets = collector.collect(local_paths)
        try:
            async for asset in observe_local_collection(
                collected_assets, lambda: bool(collector.diagnostics)
            ):
                assets.append(asset)
                record_local_asset(asset, "admitted")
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

    finalize_local_assets()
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

    def local_sourcemap_limit() -> int:
        """The size limit of a local source map (the resolver's bound unless lifted, F-05 §7.1)."""
        return local_limits.max_local_sourcemap_bytes(SourceMapResolver.MAX_SOURCEMAP_BYTES)

    async def _parse_local_sourcemap(asset: JSAsset) -> None:
        if not analysis_config.parser.resolve_sourcemaps:
            return

        resolver = SourceMapResolver(max_sourcemap_bytes=local_sourcemap_limit())
        source = decode_js_bytes(asset.content, encoding=asset_text_encoding(asset))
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

    async def _prepare_local_sourcemap_in_parent(asset: JSAsset) -> None:
        reference = source_references.get(asset.id)
        map_reference = sourcemap_references.get(asset.id)
        try:
            await _materialize_source(asset)
            await _materialize_sourcemap(asset)
            await _parse_local_sourcemap(asset)
            if isolated_execution and artifact_store is not None and asset.sourcemap_content:
                try:
                    if map_reference is None:
                        # Newly decoded inline maps were not present at collect.
                        # Persist raw JSON before releasing its parsed copy; an
                        # uncommitted resume can still replay the original JS.
                        asset.sourcemap_hash = await artifact_store.store_sourcemap(
                            asset.sourcemap_content, asset.content_hash,
                        )
                    _release_sourcemap(asset)
                except (AtomicCommitError, UnsafePathError):
                    raise
                except Exception:
                    _add_issue(
                        "asset_persistence_failed", "normalize",
                        f"Artifact persistence failed for {asset.url}", retryable=True,
                    )
                    retry_barriers.add("collect")
        except SourceUnavailable:
            _add_issue(
                "asset_source_unavailable", "normalize",
                "A stored local source could not be restored", retryable=True,
            )
            retry_barriers.add("collect")
        except SourceMapUnavailable:
            _add_issue(
                "asset_sourcemap_unavailable", "normalize",
                "A stored local source map could not be restored", retryable=True,
            )
            retry_barriers.add("collect")
        finally:
            if reference is not None:
                asset.content = b""
                source_references[asset.id] = reference
            if map_reference is not None:
                asset.sourcemap_content = None
                sourcemap_references[asset.id] = map_reference

    for asset in assets:
        record_local_asset(asset, "started")
    if analysis_config.parser.resolve_sourcemaps:
        if (
            isolated_execution and artifact_store is not None
            and supports_local_sourcemap_worker(artifact_store, SourceMapResolver)
        ):
            from bundleInspector.core.asset_executor import WorkerDeadlineExceeded
            from bundleInspector.storage.worker_transport import WorkerResourceError

            async def accept_sourcemap(outcome: SlotOutcome) -> bool:
                asset = assets[outcome.index]
                result = outcome.value
                if outcome.error is not None:
                    code = (
                        outcome.error.code if isinstance(outcome.error, WorkerResourceError)
                        else f"sourcemap_worker_{outcome.error.phase}_timeout"
                        if isinstance(outcome.error, WorkerDeadlineExceeded)
                        else "sourcemap_worker_failed"
                    )
                    _add_issue(
                        code, "normalize", f"Source map preparation failed for {asset.url}",
                        retryable=True,
                    )
                    retry_barriers.add("collect")
                elif result.status == "fallback":
                    await _prepare_local_sourcemap_in_parent(asset)
                elif result.status == "input_failed":
                    message = (
                        "A stored local source could not be restored"
                        if result.reason == "asset_source_unavailable"
                        else "A stored local source map could not be restored"
                    )
                    _add_issue(result.reason, "normalize", message, retryable=True)
                    retry_barriers.add("collect")
                elif result.status == "failed":
                    summary = f"sourcemap:{result.reason}"
                    if summary not in asset.parse_errors:
                        asset.parse_errors.append(summary)
                    _add_issue(
                        "sourcemap_resolution_failed", "normalize",
                        f"A local source map could not be resolved ({result.reason})",
                        retryable=False,
                    )
                elif result.status == "resolved":
                    parsed = result.parsed
                    asset.has_sourcemap = True
                    asset.sourcemap_url = parsed.url or asset.sourcemap_url
                    asset.sourcemap_hash = parsed.source.map_digest[:16]
                    asset.sourcemap_content = None
                    sourcemap_references[asset.id] = parsed.source
                    sourcemaps[_asset_key(asset)] = parsed
                    if result.diagnostics:
                        _add_issue(
                            "sourcemap_mapping_truncated", "normalize",
                            "A source map contained mappings beyond the decode budget",
                            retryable=False, details={"diagnostics": list(result.diagnostics)},
                        )
                # Preparation itself is not a durable normalization checkpoint.
                return False

            await run_local_sourcemap_preparation(
                assets, config=analysis_config, artifact_path=artifact_store.base_path,
                source_references=source_references, sourcemap_references=sourcemap_references,
                on_result=accept_sourcemap, max_sourcemap_bytes=local_sourcemap_limit(),
            )
        else:
            for asset in assets:
                await _prepare_local_sourcemap_in_parent(asset)

    if not assets:
        record_local_terminal("publication", "not_started", only_if_unset=True)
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

    def _announce_stage(label: str, detail: str = "") -> None:
        record_local_stage(label)
        if verbose or debug:
            suffix = f" {detail}" if detail else ""
            console.print(f"[cyan]→ {label}[/cyan]{suffix}")

    def _complete_stage(label: str, detail: str = "") -> None:
        record_local_stage(label, completed=True)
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
            normalize_schedule = DurableCheckpointSchedule.for_performance(analysis_config.performance)
            if isolated_execution:
                from bundleInspector.core.asset_executor import WorkerDeadlineExceeded
                from bundleInspector.core.isolated_normalization import run_isolated_normalization
                from bundleInspector.storage.worker_transport import WorkerResourceError

                if (worker_processes := current_worker_reserve()) is not None:
                    worker_processes.expect(sum(asset.size for asset in assets))
                pending_normalization = [
                    asset for asset in assets if _asset_key(asset) not in processed_normalized_keys
                ]
                if checkpoint is not None and pending_normalization:
                    replayed_keys = {_asset_key(asset) for asset in pending_normalization}
                    # Raw fallback analysis is useful for this partial run, but
                    # its coordinates no longer describe a normalized replay.
                    # Invalidate before publishing any new normalization marker;
                    # retain finding counts/order so sibling slices stay valid.
                    for prior in (checkpoint, checkpoint_snapshot):
                        if prior is not None:
                            for completed_field in ("analyze_complete_assets", "parse_complete_assets"):
                                completed = prior.stage_state.get(completed_field)
                                if isinstance(completed, list):
                                    prior.stage_state[completed_field] = [
                                        key for key in completed if key not in replayed_keys
                                    ]
                    del prior
                normalized_progress = len(assets) - len(pending_normalization)

                async def accept_normalization(outcome: SlotOutcome) -> bool:
                    nonlocal normalized_progress
                    asset = pending_normalization[outcome.index]
                    asset_key = _asset_key(asset)
                    normalized = outcome.error is None and outcome.value.failure_code is None
                    if normalized:
                        result = outcome.value  # Validated by the shared normalization adapter.
                        asset.content = result.content
                        asset.size = len(result.content)
                        asset.normalized_hash = result.normalized_hash
                        source_references.pop(asset.id, None)
                        if result.line_mapper is not None:
                            line_mappers[asset_key] = result.line_mapper
                        if result.skip_reason == "size limit":
                            logger.info(
                                "beautify_skipped_large_asset", url=asset.url[:160],
                                size_bytes=asset.size,
                                max_bytes=analysis_config.parser.beautify_max_bytes,
                            )
                    else:
                        if isinstance(outcome.error, WorkerResourceError):
                            code = outcome.error.code
                        elif isinstance(outcome.error, WorkerDeadlineExceeded):
                            code = f"normalization_worker_{outcome.error.phase}_timeout"
                        elif outcome.error is not None:
                            code = "normalization_worker_failed"
                        else:
                            code = outcome.value.failure_code
                        _add_issue(
                            code, "normalize", f"Normalization failed for {asset.url}",
                            retryable=True,
                        )
                        record_local_asset(asset, "degraded")
                        retry_barriers.add("collect")
                    persisted = await _store_asset(asset, stage="normalize")
                    if normalized and persisted:
                        processed_normalized_keys.add(asset_key)
                        # All typed failures at this exact operation boundary
                        # are repaired by the successful replay. A failure from
                        # this run has already left rehydrated_issue_keys.
                        for code, stage, message in tuple(rehydrated_issue_keys):
                            if stage == "normalize" and message == f"Normalization failed for {asset.url}":
                                _resolve_rehydrated_issue(code, stage, message)
                    else:
                        record_local_asset(asset, "degraded")
                        retry_barriers.add("collect")
                    _observe_checkpoint(normalize_schedule)
                    published = await _publish_scheduled_checkpoint(
                        normalize_schedule, "collect", assets=assets,
                        line_mappers_map=line_mappers,
                        stage_state={"normalize_complete_assets": sorted(processed_normalized_keys)},
                    )
                    normalized_progress += 1
                    _update(
                        10 + normalized_progress / len(assets) * 15, "Normalize",
                        f"{normalized_progress}/{len(assets)} assets",
                    )
                    return normalized and persisted and published

                await run_isolated_normalization(
                    pending_normalization, config=analysis_config,
                    artifact_path=artifact_store.base_path if artifact_store else None,
                    source_references=source_references, mode="local",
                    on_result=accept_normalization,
                )
            for i, asset in enumerate(() if isolated_execution else assets):
                asset_key = _asset_key(asset)
                if asset_key in processed_normalized_keys:
                    _update(10 + (i + 1) / len(assets) * 15, "Normalize", f"{i + 1}/{len(assets)} assets")
                    continue
                normalized = False
                try:
                    await _materialize_source(asset)
                    if analysis_config.parser.beautify:
                        original_hash = asset.content_hash or hashlib.sha256(asset.content).hexdigest()
                        content_str = decode_js_bytes(
                            asset.content, encoding=asset_text_encoding(asset),
                        )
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
                    record_local_asset(asset, "degraded")
                    retry_barriers.add("collect")
                persisted = await _store_asset(asset, stage="normalize")
                if normalized and persisted:
                    processed_normalized_keys.add(asset_key)
                else:
                    record_local_asset(asset, "degraded")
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
        if not isolated_execution:
            parser = JSParser.from_parser_config(
                analysis_config.parser,
                temp_dir=analysis_config.temp_dir,
            )
            ir_builder = IRBuilder.from_parser_config(analysis_config.parser)
        if isolated_execution:
            # Parse/IR/rules/AST persistence now share one child-local lifetime.
            # Never restore every AST into a controller-owned IR list in this mode.
            ir_list = []
            _complete_stage("Parse", "(per-asset isolated workers)")
        elif checkpoint and _local_stage_at_least(checkpoint.stage, "parse"):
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
            parse_schedule = DurableCheckpointSchedule.for_performance(analysis_config.performance)
            for i, asset in enumerate(assets):
                asset_key = _asset_key(asset)
                if asset_key in processed_parse_keys and asset.ast_hash:
                    _update(25 + (i + 1) / len(assets) * 20, "Parse", f"{i + 1}/{len(assets)} assets")
                    continue
                parsed = False
                performance_ir_ready = False
                try:
                    content_str = decode_js_bytes(
                        asset.content, encoding=asset_text_encoding(asset),
                    )
                    with measured_span("parse"):
                        parse_result = parser.parse(
                            content_str,
                            language_hint=asset.language_hint,
                        )
                    asset.parser_used = parse_result.parser_used
                    if parse_result.success and parse_result.ast:
                        with measured_span("ir"):
                            ir = ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
                        ir_list.append(ir)
                        performance_ir_ready = True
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
                        with measured_span("ast_serialize"):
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
                    record_local_asset(asset, "degraded" if performance_ir_ready else "failed")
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
        analyzer = _build_analyzer(analysis_config) if not isolated_execution else None

        content_map = {}
        asset_by_identity = {
            (asset.content_hash, asset.url): asset
            for asset in assets
        }
        for asset in (() if isolated_execution else assets):
            content_map[asset.url] = decode_js_bytes(
                asset.content, encoding=asset_text_encoding(asset),
            )

        def _open_analysis_admission(base: JournalFindings | None) -> None:
            """The analysis findings keep room in the journal for the full copies the later stages
            always write (correlation, classification, finalization: `AnalysisFindingAdmission`)."""
            from bundleInspector.core import report_finalizer as finalization
            from bundleInspector.core.journal_report import supports_journal_report_finalization

            open_admission = getattr(finding_store, "open_analysis_finding_admission", None)
            if not callable(open_admission):
                return
            copies = 0
            if _supports_journal_collaborators(Correlator(), RiskClassifier()):
                copies = 2 + int(
                    finalize_report is finalization.finalize_report
                    and finalize_report_for_output is finalization.finalize_report_for_output
                    and supports_journal_report_finalization()
                )
            open_admission(later_copies=copies, base=base)

        findings: list[Finding] | JournalFindings
        if not isolated_execution:
            # Checkpoint storage is independent of the analysis executor. Keep
            # already completed legacy assets, migrating their inline records
            # once; referenced resumes retain the same immutable pages.
            if finding_journal is not None:
                from bundleInspector.core.resource_admission import settled_io

                findings = JournalFindings(
                    finding_journal,
                    restored_findings.blocks if type(restored_findings) is JournalFindings else (),
                )
                _open_analysis_admission(findings)
                if type(restored_findings) is not JournalFindings:
                    inline_findings = (
                        restored_findings if restored_findings is not None
                        else checkpoint.findings if checkpoint else ()
                    )
                    await settled_io(
                        findings.extend, _checkpoint_journal_records(inline_findings),
                    )
                    del inline_findings
                if checkpoint is not None and checkpoint.schema_version < 3:
                    finding_update = {
                        "schema_version": 3, "findings": [],
                        "finding_blocks": list(findings.blocks),
                        "terminal_analysis_snapshot": None,
                    }
                    # Analysis was selected; release the old inline graph only
                    # in memory. Its durable checkpoint remains until commit.
                    checkpoint = checkpoint.model_copy(update=finding_update)
                    if checkpoint_snapshot is not None:
                        checkpoint_snapshot = checkpoint_snapshot.model_copy(update=finding_update)
                restored_findings = findings
            else:
                findings = list(checkpoint.findings) if checkpoint else []

        if isolated_execution:
            from bundleInspector.core.local_asset_execution import (
                journal_local_checkpoint_findings,
                run_local_isolated_analysis,
            )

            if finding_journal is not None and checkpoint is not None and checkpoint.schema_version < 3:
                restored_findings, finding_state = await journal_local_checkpoint_findings(
                    assets, checkpoint, finding_journal, restored_findings,
                )
                finding_update = {
                    "schema_version": 3,
                    "findings": [],
                    "finding_blocks": list(restored_findings.blocks),
                    # This path has selected analysis. The prior terminal graph
                    # stays durable until the next successful checkpoint write.
                    "terminal_analysis_snapshot": None,
                }
                checkpoint = checkpoint.model_copy(update={
                    **finding_update,
                    "stage_state": {**checkpoint.stage_state, **finding_state},
                })
                if checkpoint_snapshot is not None:
                    checkpoint_snapshot = checkpoint_snapshot.model_copy(update={
                        **finding_update,
                        "stage_state": {**checkpoint_snapshot.stage_state, **finding_state},
                    })

            if finding_journal is not None:
                _open_analysis_admission(
                    restored_findings if type(restored_findings) is JournalFindings else None,
                )
            journal_options: _LocalJournalOptions = ({
                "finding_journal": finding_journal,
                "restored_findings": restored_findings,
            } if finding_journal is not None else {})
            # The worker result carries each asset's cross-module summary on its findings
            # (`AssetFindings`); an executor that hands it on receives the registry.
            executor_parameters = inspect.signature(run_local_isolated_analysis).parameters
            summary_options: dict[str, Any] = (
                {cross_module_summary_option: cross_module_summaries.add}
                if cross_module_summary_option in executor_parameters
                else {}
            )
            if module_export_summary_option in executor_parameters:
                summary_options[module_export_summary_option] = module_export_summaries.add
            findings = await run_local_isolated_analysis(
                assets, config=analysis_config,
                artifact_path=artifact_store.base_path if artifact_store else None,
                line_mappers=line_mappers, sourcemaps=sourcemaps, checkpoint=checkpoint,
                store_asset=_store_asset, publish_checkpoint=_publish_scheduled_checkpoint,
                add_issue=_add_issue, promote_events=_promote_analysis_events,
                record_asset=record_local_asset, retry_barriers=retry_barriers,
                update=lambda done, total: _update(
                    25 + done / max(total, 1) * 60, "Analyze", f"{done}/{total} assets"
                ),
                checkpoint_enabled=finding_store is not None,
                source_references=source_references,
                **journal_options,
                **summary_options,
            )
            if (worker_processes := current_worker_reserve()) is not None:
                # The remaining stages work in this process and can use the memory of the workers.
                await worker_processes.close()
            _complete_stage("Analyze", f"({len(findings)} findings)")
        elif checkpoint and _local_stage_at_least(checkpoint.stage, "analyze"):
            for restored_asset in assets:
                record_local_asset(
                    restored_asset, "partial" if restored_asset.parse_errors else "completed"
                )
            _complete_stage("Analyze", "(restored from checkpoint)")
        else:
            assert analyzer is not None
            checkpoint_state = checkpoint.stage_state if checkpoint else {}
            analyzed_asset_keys = set(checkpoint_state.get("analyze_complete_assets", []))
            legacy_analyzed_hashes = set(checkpoint_state.get("analyze_complete_hashes", []))
            analyzed_asset_keys.update(
                _asset_key(asset)
                for asset in assets
                if asset.content_hash in legacy_analyzed_hashes
            )
            analyze_schedule = DurableCheckpointSchedule.for_performance(analysis_config.performance)
            for i, ir in enumerate(ir_list):
                analyzed_asset = asset_by_identity.get((ir.file_hash, ir.file_url))
                analyzed_asset_key = (
                    _asset_key(analyzed_asset)
                    if analyzed_asset is not None
                    else f"{ir.file_hash}:{ir.file_url}"
                )
                if analyzed_asset_key in analyzed_asset_keys:
                    if analyzed_asset is not None:
                        record_local_asset(
                            analyzed_asset, "partial" if analyzed_asset.parse_errors else "completed"
                        )
                    _update(45 + (i + 1) / max(len(ir_list), 1) * 40, "Analyze", f"{i + 1}/{max(len(ir_list), 1)} assets")
                    continue
                file_findings: list[Finding] = []
                analyzed = False
                try:
                    context = AnalysisContext(
                        file_url=ir.file_url,
                        file_hash=ir.file_hash,
                        source_content=content_map.get(ir.file_url, ""),
                        is_first_party=True,
                    )
                    if analyzed_asset is not None:
                        # Byte-identical inputs are analysed once; record the other paths so
                        # path-based context uses the strongest alias (FIX-C S-4).
                        context.metadata[SOURCE_ALIAS_URLS_METADATA_KEY] = source_alias_urls(
                            analyzed_asset.url,
                            (item.url for item in analyzed_asset.provenance),
                        )
                    # Unified analysis path: the SAME AssetAnalyzer the serial/parallel scan
                    # pipeline uses (analyze -> annotate -> line-map), so there is no
                    # local-vs-orchestrator drift. Enrichment failures degrade metadata but
                    # never drop findings (secured inside analyze_prebuilt_ir).
                    sourcemap = sourcemaps.get(analyzed_asset_key)
                    if isinstance(sourcemap, ParsedSourceMapReference):
                        raise SourceMapUnavailable()
                    file_findings = analyzer.analyze_prebuilt_ir(
                        ir,
                        context,
                        line_mapper=(
                            line_mappers.get(analyzed_asset_key)
                            or line_mappers.get(ir.file_hash)
                        ),
                        sourcemap=sourcemap,
                    )
                    cross_module_summaries.add(
                        getattr(file_findings, "cross_module_summary", None)
                    )
                    module_export_summaries.add(
                        getattr(file_findings, "module_export_summary", None)
                    )
                    asset_errors_added = False
                    aggregate_contributions: list[str] = []
                    promoted_events = _promote_analysis_events(
                        context.metadata.get("analysis_incomplete", [])
                    )
                    for event in promoted_events:
                        summary = _virtual_event_summary(event)
                        if (
                            analyzed_asset is not None
                            and summary
                            and summary not in analyzed_asset.parse_errors
                        ):
                            analyzed_asset.parse_errors.append(summary)
                            asset_errors_added = True
                            aggregate_contributions.append(summary)
                    if analyzed_asset is not None and getattr(ir, "partial", False):
                        for error in getattr(ir, "errors", ()) or ():
                            if error not in analyzed_asset.parse_errors:
                                analyzed_asset.parse_errors.append(error)
                                asset_errors_added = True
                                aggregate_contributions.append(error)
                    if asset_errors_added:
                        _add_issue(
                            "asset_analysis_incomplete",
                            "analyze",
                            "A JavaScript asset was not fully analyzed",
                            retryable=False,
                            details=asset_aggregate_issue_details(
                                aggregate_contributions, promoted_events,
                            ),
                        )
                    analyzed = True
                except Exception as e:
                    if verbose and not quiet:
                        console.print(f"[yellow]Analysis error: {e}[/yellow]")
                    else:
                        logger.warning("analysis_error", error=str(e))
                    _add_issue(
                        "analysis_exception",
                        "analyze",
                        f"Analysis failed for {ir.file_url}: {e}",
                        retryable=True,
                    )
                if analyzed:
                    if type(findings) is JournalFindings:
                        await settled_io(findings.extend, file_findings)
                    else:
                        findings.extend(file_findings)
                    analyzed_asset_keys.add(analyzed_asset_key)
                    if analyzed_asset is not None:
                        performance_partial = bool(
                            analyzed_asset.parse_errors
                            or getattr(ir, "partial", False)
                            or status_events(context.metadata.get("analysis_incomplete") or ())
                        )
                        record_local_asset(
                            analyzed_asset, "partial" if performance_partial else "completed"
                        )
                else:
                    if analyzed_asset is not None:
                        record_local_asset(analyzed_asset, "failed")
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
        findings = _link_module_exports(findings)
        findings = _link_member_paths(findings)
        await _link_cross_module_flows(findings)
        _update(85, "Correlate", f"{len(findings)} findings")
        correlator = Correlator()
        if type(findings) is JournalFindings and _supports_journal_collaborators(correlator):
            from bundleInspector.correlator.journal import correlate_journal

            correlation_graph, findings = correlate_journal(correlator, findings)
        else:
            if type(findings) is JournalFindings:
                findings = list(findings)
            correlation_graph = correlator.correlate(cast(list[Finding], findings))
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
        classified_count = 0
        finding_count = max(len(findings), 1)

        def classify_one(finding: Finding) -> None:
            nonlocal classified_count
            classifier.classify(finding, correlation_graph)
            classified_count += 1
            _update(90 + classified_count / finding_count * 8, "Classify", f"{classified_count}/{finding_count} findings")

        if type(findings) is JournalFindings and _supports_journal_collaborators(correlator, classifier):
            from bundleInspector.correlator.journal import transform_journal

            findings = transform_journal(findings, classify_one)
        else:
            if type(findings) is JournalFindings:
                findings = list(findings)
            for finding in findings:
                classify_one(finding)
        _complete_stage("Classify", f"({len(findings)} findings)")

        # Build report
        _announce_stage("Report")
        _update(98, "Report", "assembling output")
        end_time = datetime.now(timezone.utc)
        duration = (end_time - start_time).total_seconds()

        report_assets: list[JSAsset] = []
        projected_asset_origins: list[tuple[JSAsset, JSAsset]] = []
        for asset in assets:
            if isolated_execution and not defer_report_sources:
                # Public output owns its restored bodies. Keep the admitted
                # descriptors body-free through the terminal checkpoint write.
                asset = asset.model_copy(deep=True)
            try:
                if defer_report_sources and asset.id in source_references:
                    assert artifact_store is not None
                    # Preserve the final durability check without collecting
                    # every stored source in the CLI's raw-off Report.
                    await source_references[asset.id].load(artifact_store, asset)
                else:
                    await _materialize_source(asset)
            except SourceUnavailable:
                _add_issue(
                    "asset_source_unavailable", "report",
                    "A stored local source could not be restored for output", retryable=True,
                )
            try:
                if defer_report_sources and asset.id in sourcemap_references:
                    assert artifact_store is not None
                    await sourcemap_references[asset.id].load(artifact_store, asset)
                else:
                    await _materialize_sourcemap(asset)
            except SourceMapUnavailable:
                _add_issue(
                    "asset_sourcemap_unavailable", "report",
                    "A stored local source map could not be restored for output", retryable=True,
                )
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
                    projected_asset_origins.append((projected, asset))
            else:
                report_assets.append(asset)

        from bundleInspector.core import report_finalizer as finalization
        from bundleInspector.core.journal_report import (
            finalize_journal_report,
            supports_journal_report_finalization,
        )

        journal_finalization = (
            type(findings) is JournalFindings
            and finalize_report is finalization.finalize_report
            and finalize_report_for_output is finalization.finalize_report_for_output
            and supports_journal_report_finalization()
        )
        from bundleInspector.reporter.spooled_preparation import storage_spool_session_active

        journal_storage = (
            journal_finalization
            and mark_report_presentation_only is finalization.mark_report_presentation_only
            and supports_journal_report_storage(finding_store)
            # A public body-free Report outlives this call and has no command
            # spool owner. Its existing list/sanitizer snapshot supplies later
            # renderer reuse; command callers keep the streaming journal path.
            and (not defer_report_sources or storage_spool_session_active())
        )
        if type(findings) is JournalFindings and not journal_finalization:
            findings = list(findings)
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
            findings=[] if type(findings) is JournalFindings else cast(list[Finding], findings),
            correlations=correlations,
            clusters=clusters,
            duration_seconds=duration,
            completed_at=end_time,
            completeness=_completeness(),
        )
        record_analysis_terminal(report)
        with observe_local_publication():
            mark_runtime_observation(
                report,
                state="not_collected",
                observed_request_count=0,
                reason_code="analysis_mode_local",
            )
            mark_correlation_quality(report, correlation_graph)
            from bundleInspector.core.report_budget import fit_report_for_projection

            def _record_report_fit_issue(**issue: Any) -> None:
                _add_issue(
                    issue["code"], "report", issue["message"], retryable=False,
                    affected_count=issue["affected_count"], details=issue["details"],
                )

            terminal_unstored = False
            if journal_finalization:
                assert type(findings) is JournalFindings
                from bundleInspector.core.resource_admission import settled_io
                from bundleInspector.core.terminal_analysis import capture_terminal_analysis_journal

                _result, findings = finalize_journal_report(report, findings)
                # R2-01b: fit the finalized report into the projection budget before any capture.
                findings, report_fit = fit_report_for_projection(
                    report, findings, _record_report_fit_issue,
                )
                # The rewrites above go through the journal: disclose its record-limit rule before capture.
                if _fold_journal_degradation() or report_fit.changed:
                    report.completeness = _completeness()
                    finalization.normalize_report_completeness(report)
                if finding_store is not None:
                    from bundleInspector.storage.analysis_finding_journal import (
                        AnalysisFindingLimitError,
                    )
                    from bundleInspector.storage.report_record_spool import SpoolLimitError

                    failures = checkpoint_failures
                    try:
                        terminal = await settled_io(capture_terminal_analysis_journal, report, findings)
                    except (SpoolLimitError, AnalysisFindingLimitError) as error:
                        if isinstance(error, SpoolLimitError) and error.scope != "record":
                            raise
                        if isinstance(error, AnalysisFindingLimitError) and error.reason is None:
                            raise
                        # A final finding over the record limit in its inert form, or an inert copy
                        # the journal quotas leave no room for: the terminal checkpoint cannot hold
                        # this report, so it is not stored (R4-01).
                        _record_local_checkpoint_failure("analyze", error)
                    else:
                        await _store_local_checkpoint(
                            "analyze", assets=report.assets, findings=findings,
                            terminal_analysis_snapshot=terminal,
                        )
                    if checkpoint_failures != failures:
                        # The report discloses an unstored terminal checkpoint too (R4-01) and is
                        # not published: publication never passes an unstored terminal checkpoint.
                        terminal_unstored = True
                        report.completeness = _completeness()
                        finalization.normalize_report_completeness(report)
                if not journal_storage:
                    report.findings = list(findings)
            else:
                finalize_report(report)
                if defer_report_sources:
                    finalize_report_for_output(report)
                report.compute_summary()
                # R2-01b: fit the finalized report into the projection budget before any capture.
                _fitted, report_fit = fit_report_for_projection(
                    report, report.findings, _record_report_fit_issue,
                )
                if report_fit.changed:
                    report.completeness = _completeness()
                    finalization.normalize_report_completeness(report)
                if finding_store is not None:
                    from bundleInspector.core.terminal_analysis import capture_terminal_analysis

                    failures = checkpoint_failures
                    await _store_local_checkpoint(
                        "analyze", assets=report.assets, findings=report.findings,
                        terminal_analysis_snapshot=capture_terminal_analysis(report),
                    )
                    if checkpoint_failures != failures:
                        # The report discloses an unstored terminal checkpoint too (R4-01) and is
                        # not published: publication never passes an unstored terminal checkpoint.
                        terminal_unstored = True
                        report.completeness = _completeness()
                        finalization.normalize_report_completeness(report)
            def _disclose_presentation_copy(
                reason: Literal["persistence_failed", "mcp_publication_unavailable"],
            ) -> None:
                # The presentation-only copy goes through the journal too: what its quotas left
                # out of this report is disclosed in it.
                if _fold_journal_degradation():
                    report.completeness = _completeness()
                    finalization.normalize_report_completeness(report)
                    mark_report_presentation_only(report, reason=reason)

            if storage_owned is False:
                mark_report_presentation_only(
                    report,
                    reason="mcp_publication_unavailable",
                )
                if journal_storage:
                    assert type(findings) is JournalFindings
                    _result, findings = finalize_journal_report(
                        report, findings, provision_join_context=False,
                    )
                    _disclose_presentation_copy("mcp_publication_unavailable")
            report_stored = False
            if (storage_owned is True or storage_owned is False) and not terminal_unstored:
                if journal_storage:
                    report_stored = await _store_report(report, findings=findings)
                else:
                    report_stored = await _store_report(report)
            persistence_failed = storage_owned is not False and not report_stored
            if storage_owned is False:
                record_local_publication_result(
                    report, stored=report_stored, canonical_eligible=False
                )
            elif not report_stored:
                record_local_terminal("publication", "failed")
                mark_report_presentation_only(report, reason="persistence_failed")
                if journal_storage:
                    assert type(findings) is JournalFindings
                    if await settled_io(findings.journal.has_room, findings.size_bytes, len(findings)):
                        # Keep presentation-only rows on disk and remove their join
                        # authority before native output prepares its own spool.
                        _result, findings = finalize_journal_report(
                            report, findings, provision_join_context=False,
                        )
                        _disclose_presentation_copy("persistence_failed")
                    else:
                        # The journal quotas leave no room for that copy (they also kept the
                        # terminal checkpoint from being stored): the rows lose their join
                        # authority in memory, as in legacy execution, instead of being left out.
                        report.findings = await settled_io(list, findings)
                        finalize_report(report, provision_join_context=False)
                        findings = report.findings
                        journal_storage = False
            else:
                record_local_publication_result(report, stored=True, canonical_eligible=True)
            command_report = (
                retain_journal_command_report(report, findings, allow_unstored=persistence_failed)
                if journal_storage and type(findings) is JournalFindings
                and (report_stored or persistence_failed) else None
            )
            if journal_storage and command_report is None:
                # Public/custom callers keep their existing complete list;
                # eligible native commands also retain rows on store failure.
                report.findings = list(findings)
            if command_report is None:
                report.compute_summary()

        if defer_report_sources and command_report is None:
            from bundleInspector.reporter.prepared_snapshot import has_prepared_generation

            # Finalization can reorder classifier metadata and invalidate the
            # stored generation. Check the graph the CLI will actually render.
            finalize_report_for_output(report)
            if report_source_reader(report) is None and not has_prepared_generation(report):
                for asset in assets:
                    try:
                        await _materialize_source(asset)
                        await _materialize_sourcemap(asset)
                    except (SourceUnavailable, SourceMapUnavailable) as exc:
                        _add_issue(
                            str(exc), "report", "A stored local source could not be restored for output",
                            retryable=True,
                        )
                        report.completeness = _completeness()
                for projected, original in projected_asset_origins:
                    projected.content = original.content
                    projected.sourcemap_content = original.sourcemap_content
                report.compute_summary()

        _complete_stage("Report", f"({report.summary.total_findings} findings)")
        _update(100, "Complete", f"{report.summary.total_findings} findings")
        return command_report if command_report is not None else report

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
    resume_analysis_status = None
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
        resume_analysis_status = observed_analysis_status(report)
        if not owned:
            mark_report_presentation_only(
                report,
                reason="mcp_publication_unavailable",
            )
            report.compute_summary()
            record_analysis_status(resume_analysis_status)
            record_local_terminal("publication", "not_started", only_if_unset=True)
            return report

        with observe_local_publication(start=False):
            repaired = False
            if runtime_observation_marker(report) is None:
                record_local_terminal("publication", "started")
                mark_runtime_observation(
                    report,
                    state="not_collected",
                    observed_request_count=0,
                    reason_code="analysis_mode_local",
                )
                repaired = True
            if correlation_quality_marker(report) is None:
                record_local_terminal("publication", "started")
                ensure_correlation_quality_marker(report)
                repaired = True
            if not is_canonical_report(report):
                record_local_terminal("publication", "started")
                finalize_report(report)
                repaired = True
            if repaired:
                from bundleInspector.storage.finding_store import FindingStore

                report.compute_summary()
                try:
                    await FindingStore(
                        job_root,
                        stream_reports=(config is not None and config.performance.execution == "isolated"),
                        **({
                            "report_package_max_bytes": config.performance.report_package_quota_mib * 1024 * 1024,
                        } if config is not None and config.performance.execution == "isolated"
                           and config.performance.report_package_enabled else {}),
                    ).store_report(report)
                except (AtomicCommitError, UnsafePathError):
                    raise
                except Exception as e:
                    record_local_terminal("publication", "failed")
                    logger.warning(
                        "local_resume_report_store_error",
                        job_id=job_id,
                        report_id=report.id,
                        error=str(e),
                    )
                    mark_report_presentation_only(report, reason="persistence_failed")
                    report.compute_summary()
                else:
                    record_local_publication_result(report, stored=True, canonical_eligible=True)
        record_analysis_status(resume_analysis_status)
        record_local_terminal("publication", "not_started", only_if_unset=True)
        return report
    except (AtomicCommitError, JobAccessError, UnsafePathError):
        record_analysis_status(resume_analysis_status)
        record_local_terminal("collection", "not_started", only_if_unset=True)
        record_local_terminal("publication", "not_started", only_if_unset=True)
        raise
    except Exception as e:
        logger.warning("local_resume_report_load_error", job_id=job_id, error=str(e))
        return None


@main.command()
@click.option("--job-id", required=True, help="Local-owned job containing the analysis checkpoint")
@click.option(
    "--from-checkpoint", type=click.Choice(["latest-terminal-analysis"]),
    default="latest-terminal-analysis", show_default=True,
)
@click.option("--attempt-id", default=None, help="Publication attempt ID; a new ID is generated by default")
@click.option("--resume-attempt", is_flag=True, help="Recover the exact existing attempt without another report commit")
@click.option("--allow-partial-analysis", is_flag=True, help="Explicitly accept incomplete analysis or a supported older checkpoint")
@click.option(
    "--report-package-quota-mib", type=click.IntRange(1, 1048576), default=None,
    help="Enable large report packages with this retained per-job quota; repeat the same value on retry",
)
@click.option(
    "--cache-dir", type=click.Path(path_type=Path, file_okay=False), default=None,
    help="Existing cache directory; defaults to the standard BundleInspector cache",
)
@click.option("--format", "-f", type=click.Choice(["json", "html", "sarif"]), default="html", show_default=True)
@click.option("--output", "-o", required=True, type=click.Path(path_type=Path), help="Output file outside the cache directory")
@click.option("--locale", callback=_normalize_locale_option, default="en", show_default=True)
@click.option("--quiet", "-q", is_flag=True)
@report_source_session()
def publish(
    job_id: str, from_checkpoint: str, attempt_id: str | None, resume_attempt: bool,
    allow_partial_analysis: bool, cache_dir: Path | None,
    format: Literal["json", "html", "sarif"], output: Path,
    locale: Literal["en", "ko"], quiet: bool, report_package_quota_mib: int | None,
) -> None:
    """Publish frozen checkpoint analysis without rerunning collection or analysis."""
    import uuid

    from bundleInspector.core.publication_resume import (
        record_publication_output,
        resume_publication_only,
    )
    from bundleInspector.reporter.stored_output import validate_stored_output_target
    from bundleInspector.storage.identifiers import validate_portable_component

    if resume_attempt and attempt_id is None:
        raise click.UsageError("--resume-attempt requires --attempt-id")
    selected_attempt = attempt_id or str(uuid.uuid4())
    try:
        validate_portable_component(selected_attempt, label="attempt_id")
    except ValueError:
        raise click.BadParameter("must be a lowercase portable identifier", param_hint="--attempt-id") from None
    cache_root = cache_dir if cache_dir is not None else Config().cache_dir
    if cache_root.is_dir():
        _configure_report_spools(cache_root)
    result = None
    try:
        output_path = validate_stored_output_target(cache_root, output)
        package_options: _PublicationPackageOptions = (
            {"report_package_max_bytes": report_package_quota_mib * 1024 * 1024}
            if report_package_quota_mib is not None else {}
        )
        result = asyncio.run(resume_publication_only(
            cache_dir=cache_root, job_id=job_id, requested_format=format, locale=locale,
            allow_partial_analysis=allow_partial_analysis,
            attempt_id=selected_attempt, resume_attempt=resume_attempt,
            **package_options,
        ))
        config = Config.model_validate({
            "performance": {"execution": "isolated"},
            "output": {"format": format, "locale": locale},
        })

        def check_target() -> None:
            if validate_stored_output_target(cache_root, output) != output_path:
                raise ValueError("publication output target changed during rendering")

        if result.package is not None:
            _write_stored_package_output(
                result.package, format, locale, output_path, check_target,
                cache_root=cache_root, job_id=job_id,
            )
        else:
            if result.report is None:
                raise ValueError("publication output is unavailable")
            _publish_streaming_output(
                _build_reporter(config), result.report, output_path, config,
                before_commit=check_target, apply_filters=False,
            )
        record_publication_output(
            cache_dir=cache_root, job_id=job_id, attempt_id=selected_attempt,
            head=result.head, succeeded=True,
        )
    except (KeyboardInterrupt, asyncio.CancelledError):
        raise click.ClickException(
            f"Publication was cancelled. Attempt: {selected_attempt}. "
            "Retry with --attempt-id and --resume-attempt."
        ) from None
    except Exception:
        if result is not None:
            try:
                record_publication_output(
                    cache_dir=cache_root, job_id=job_id, attempt_id=selected_attempt,
                    head=result.head, succeeded=False,
                )
            except Exception:
                pass
        raise click.ClickException(
            f"Publication or output failed. Attempt: {selected_attempt}. "
            "Check the owned checkpoint and output path; retry an existing attempt "
            "with --attempt-id and --resume-attempt."
        ) from None
    if not quiet:
        console.print(
            f"[green]Report published to: {escape(str(output_path))}[/green] "
            f"(attempt {escape(selected_attempt)})"
        )


@main.command()
@click.option("--job-id", required=True, help="Local-owned job containing the stored report")
@click.option("--report-id", default=None, help="Exact stored report ID; defaults to the latest commit")
@click.option(
    "--cache-dir", type=click.Path(path_type=Path, file_okay=False), default=None,
    help="Existing cache directory; defaults to the standard BundleInspector cache",
)
@click.option(
    "--format", "-f", type=click.Choice(["json", "html", "sarif"]), default="html",
    show_default=True, help="Output format",
)
@click.option("--output", "-o", required=True, type=click.Path(path_type=Path), help="Output file outside the cache directory")
@click.option(
    "--locale", callback=_normalize_locale_option, default=None,
    help="Dashboard locale; defaults to the stored report locale or en",
)
@click.option("--quiet", "-q", is_flag=True, help="Suppress the successful output message")
@report_source_session()
def render(
    job_id: str,
    report_id: str | None,
    cache_dir: Path | None,
    format: str,
    output: Path,
    locale: str | None,
    quiet: bool,
) -> None:
    """Render an authenticated stored report without collection or analysis.

    Uses existing stored values. Partial reports remain partial; missing or
    invalid storage fails without starting a scan or recovering a checkpoint.
    """
    from bundleInspector.reporter.stored_output import (
        load_stored_report,
        validate_stored_output_target,
    )

    cache_root = cache_dir if cache_dir is not None else Config().cache_dir
    if cache_root.is_dir():
        _configure_report_spools(cache_root)
    try:
        output_path = validate_stored_output_target(cache_root, output)

        def check_target() -> None:
            if validate_stored_output_target(cache_root, output) != output_path:
                raise ValueError("stored report output target changed during rendering")

        if format in ("json", "sarif", "html"):
            from bundleInspector.reporter.package_output import load_stored_package

            package = asyncio.run(load_stored_package(cache_root, job_id, report_id))
            if package is not None:
                _write_stored_package_output(
                    package, format, locale, output_path, check_target,
                    cache_root=cache_root, job_id=job_id,
                )
                if not quiet:
                    console.print(f"[green]Stored report rendered to: {escape(str(output_path))}[/green]")
                return
        snapshot = asyncio.run(load_stored_report(cache_root, job_id, report_id))
        report = snapshot.report
        # Only presentation format/locale are inherited. Persisted analysis
        # options do not restore absent raw bodies or filter findings.
        config = Config.model_validate({
            "performance": {"execution": "isolated"},
            "output": {"format": format, "locale": locale or _stored_output_locale(report)},
        })

        _publish_streaming_output(
            _build_reporter(config), report, output_path, config,
            before_commit=check_target, apply_filters=False,
        )
    except (KeyboardInterrupt, asyncio.CancelledError):
        raise click.ClickException("Stored report rendering was cancelled.") from None
    except Exception:
        # Validation/decoder/renderer errors can contain persisted source text.
        # Do not echo those values or imply a post-replace failure rolled back.
        raise click.ClickException(
            "Stored report rendering failed. Check the job, authenticated storage, "
            "and an output path outside the cache directory."
        ) from None
    if not quiet:
        console.print(f"[green]Stored report rendered to: {escape(str(output_path))}[/green]")


@main.command()
@click.option("--job-id", required=True, help="Local-owned job containing the stored report")
@click.option("--report-id", default=None, help="Exact stored report ID; defaults to the latest commit")
@click.option(
    "--cache-dir", type=click.Path(path_type=Path, file_okay=False), default=None,
    help="Existing cache directory; defaults to the standard BundleInspector cache",
)
@click.option(
    "--output", "-o", required=True, type=click.Path(path_type=Path, dir_okay=True, file_okay=False),
    help="Directory for the generated material, outside the cache directory",
)
@click.option("--quiet", "-q", is_flag=True, help="Suppress the successful output message")
@report_source_session()
def replay(
    job_id: str,
    report_id: str | None,
    cache_dir: Path | None,
    output: Path,
    quiet: bool,
) -> None:
    """Generate bulk replay material for a stored report's requests, one file per target.

    Reads an authenticated stored report and writes shell material; it starts no collection and
    sends no request. The scanner deliberately has no bulk runner: firing a report's requests
    back at a live site is the operator's decision, made against a target they are authorized to
    test. No credential value is written -- a session is referenced through BI_REPLAY_COOKIE and
    BI_REPLAY_TOKEN, which the operator exports before running anything.
    """
    from bundleInspector.reporter.replay_bundle import build_replay_bundle
    from bundleInspector.reporter.stored_output import (
        load_stored_report,
        validate_stored_output_target,
    )

    cache_root = cache_dir if cache_dir is not None else Config().cache_dir
    if cache_root.is_dir():
        _configure_report_spools(cache_root)
    try:
        # `validate_stored_output_target` is the containment check `render` applies, and it is
        # file-oriented: it rejects a directory outright. So every material file is validated by
        # its own path, which also catches a directory inside the cache before anything is
        # created -- `output / name` resolves through `output`'s parent whether or not it exists.
        snapshot = asyncio.run(load_stored_report(cache_root, job_id, report_id))
        files = build_replay_bundle(snapshot.report)
        if not files:
            raise click.ClickException(
                "The stored report holds no replayable request contract, so there is no "
                "material to generate."
            )
        targets = {
            name: validate_stored_output_target(cache_root, output / name)
            for name in sorted(files)
        }
        output.mkdir(parents=True, exist_ok=True)
        for name, text in sorted(files.items()):
            # Re-checked per file, as `render` re-checks at its writer boundary: the destination
            # must not have been swapped while material was being written.
            if validate_stored_output_target(cache_root, output / name) != targets[name]:
                raise ValueError("replay output target changed during generation")
            # Bytes, not text mode: shell material must keep LF endings on every platform.
            targets[name].write_bytes(text.encode("utf-8"))
    except click.ClickException:
        raise
    except (KeyboardInterrupt, asyncio.CancelledError):
        raise click.ClickException("Replay material generation was cancelled.") from None
    except Exception:
        # Validation/decoder errors can carry persisted source text; do not echo those values.
        raise click.ClickException(
            "Replay material generation failed. Check the job, authenticated storage, "
            "and an output path outside the cache directory."
        ) from None
    if not quiet:
        written = len(files) - 1
        console.print(
            f"[green]Replay material for {written} "
            f"{'group' if written == 1 else 'groups'} written to: {escape(str(output))}[/green]"
        )
        console.print(
            f"[yellow]Export {escape('BI_REPLAY_COOKIE')} and {escape('BI_REPLAY_TOKEN')} before "
            "running any of it; nothing in it is run by the scanner.[/yellow]"
        )


@main.command()
@click.argument("report_file", type=click.Path(exists=True, dir_okay=False))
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
    try:
        report = _load_report_for_convert(report_file)
    except (ValueError, RecursionError) as error:
        raise click.BadParameter(f"{report_file}: {_option_error(error)}", param_hint="'REPORT_FILE'") from error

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

    try:
        content = Path(path).read_text(encoding="utf-8-sig")  # tolerate a Windows-authored BOM
    except UnicodeDecodeError as error:
        raise click.BadParameter(f"{path} is not UTF-8 text: {error}", param_hint="'--headers-file'") from error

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
    cookies = auth.request_cookies()

    if not all_headers and not cookies:
        return

    con.print("[cyan]Authentication Configuration:[/cyan]")

    if all_headers:
        con.print(f"  Custom headers: {len(all_headers)}")
        for name, value in all_headers.items():
            con.print(f"    {escape(name)}: {escape(value)}")

    if cookies:
        con.print(f"  Cookies: {len(cookies)} configured")

    if config.crawler.user_agent != CrawlerConfig().user_agent:
        con.print(f"  User-Agent: {config.crawler.user_agent[:60]}")

    con.print()


def _import_cookies(
    cookies_file: str | None,
    cookies_from: str | None,
    quiet: bool,
    target_urls: list[str] | None = None,
) -> tuple[ImportedCookie, ...]:
    """Import cookies from file or browser, keeping each cookie's host.

    Records rather than a flat ``name -> value`` mapping, because a run collecting several
    authenticated sites has to send each site only its own session, and two sites commonly use
    the same cookie name (``sid``, ``session``) -- in a flat mapping one simply overwrites the
    other. :func:`_build_config` turns these records into per-origin credentials.
    """
    if cookies_file and cookies_from:
        raise click.UsageError("Cannot specify both --cookies-file and --cookies-from")

    if not (cookies_file or cookies_from):
        return ()

    from bundleInspector.core.cookie_import import import_cookie_records

    source = cookies_file or cookies_from
    assert source is not None

    records: tuple[ImportedCookie, ...] = ()
    try:
        if cookies_from:
            # Query the browser database once per target host instead of reading the whole jar:
            # every target is covered, and cookies for the operator's unrelated sites are never
            # loaded. The previous single-domain filter stopped at the first URL, so a second
            # target silently received none of its own cookies.
            hosts = _distinct_target_hosts(target_urls or [])
            if hosts:
                collected: dict[tuple[str, str, str, str], ImportedCookie] = {}
                for host in hosts:
                    for record in import_cookie_records(source, domain=host):
                        collected[(record.name, record.value, record.domain, record.path)] = record
                records = tuple(collected.values())
            else:
                records = import_cookie_records(source)
        else:
            records = import_cookie_records(source)
        if not quiet:
            hosts_seen = len({record.domain for record in records if record.domain})
            attribution = f" across {hosts_seen} hosts" if hosts_seen > 1 else ""
            console.print(
                f"[green]Imported {len(records)} cookies{attribution} from "
                f"{cookies_file or cookies_from}[/green]"
            )
    except Exception as e:
        console.print(f"[yellow]Cookie import warning: {e}[/yellow]")

    return records


def _distinct_target_hosts(urls: list[str]) -> list[str]:
    """Each target URL's hostname, in order, without duplicates."""
    from urllib.parse import urlparse as _urlparse

    hosts: list[str] = []
    for url in urls:
        host = (_urlparse(url).hostname or "").lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _generate_wordlist(
    report: Report | JournalCommandReport,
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


def _generate_api_map(report: Report | JournalCommandReport, report_path: Path, quiet: bool) -> None:
    """Generate API map from report findings."""
    from bundleInspector.correlator.api_map import build_api_map

    builder = build_api_map(report)

    # Save JSON API map (replayable route tree only; its schema is unchanged)
    json_path = report_path.parent / "api_map.json"
    atomic_publish_text(json_path, builder.to_json())

    # Save the separate unverified request-site section (OUT-04). It is never merged into the
    # replayable route tree above.
    unverified_path = report_path.parent / "api_map_unverified.json"
    atomic_publish_text(unverified_path, builder.unverified_to_json())

    # Save ASCII tree (route tree, then the separately headed unverified section)
    tree_path = report_path.parent / "api_map.txt"
    tree_content = builder.to_tree_string()
    atomic_publish_text(tree_path, tree_content)

    if not quiet:
        # Print tree summary to console
        total_domains = len(builder.domains)
        total_endpoints = sum(d.total_endpoints for d in builder.domains.values())
        total_unverified = len(builder.unverified_request_sites)
        console.print(
            f"\n[bold]API Map: {total_domains} domains, {total_endpoints} endpoints[/bold]"
            f"  [dim]+ {total_unverified} unverified request site(s) (separate section, "
            f"not replayable)[/dim]"
        )

        # Print truncated tree (first 30 lines); escape because URLs/paths may contain markup
        tree_lines = tree_content.split("\n")
        for line in tree_lines[:30]:
            console.print(f"  {escape(line)}")
        if len(tree_lines) > 30:
            console.print(f"  ... ({len(tree_lines) - 30} more lines)")

        console.print(f"  [green]API map saved to: {json_path}[/green]")
        console.print(f"  [green]Unverified request sites saved to: {unverified_path}[/green]")
        console.print(f"  [green]API tree saved to: {tree_path}[/green]")


main.add_command(bounded_command)


if __name__ == "__main__":
    main()
