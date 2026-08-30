"""
Pipeline orchestrator - main entry point.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from collections.abc import Awaitable, Callable, Coroutine, Iterable, Mapping
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from inspect import isawaitable
from itertools import islice
from time import perf_counter
from typing import Any, Literal, TypeVar
from urllib.parse import urljoin, urlparse

import httpx
import structlog
from cryptography.exceptions import InvalidTag

from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import MultiPageStaticCollector, StaticCollector
from bundleInspector.config import Config
from bundleInspector.core.asset_analysis import analyze_asset_task_with_telemetry, init_worker
from bundleInspector.core.asset_analysis_coverage import capture_rule_engine_pass_inventory
from bundleInspector.core.asset_analyzer import (
    AssetAnalyzer,
    _append_http_authority_record,
    _asset_enrichment_event,
    _ir_incomplete_event,
    _virtual_event_summary,
)
from bundleInspector.core.asset_stage_scheduler import (
    MAX_COMPLEXITY_ESTIMATE,
    AssetStageCheckpointProjectionV2,
    AssetStageFailureKindV2,
    AssetStageTerminalKindV2,
    AssetStageTerminalOutcomeV2,
    AssetStageV2,
    AssetStageWorkItemV2,
    build_asset_stage_work_item_v2,
    run_isolated_asset_stage_work,
)
from bundleInspector.core.checkpoint_schedule import (
    AdaptiveResumeCanaryPlanResultV1,
    AdaptiveResumeCanaryReason,
    AdaptiveResumeCanaryStatus,
    AdaptiveResumeExecutionResultV1,
    AdaptiveResumeQueueV1,
    DurableCheckpointSchedule,
    closed_adaptive_resume_execution,
    completed_adaptive_resume_execution,
)
from bundleInspector.core.completeness_limits import (
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE,
    MAX_COMPLETENESS_COUNTER,
    MAX_COMPLETENESS_STATUS_CODES,
    MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS,
    MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS,
)
from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    ensure_correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.http_cross_asset_resolution import (
    MAX_HTTP_RESOLUTION_ENVELOPE_BYTES,
    HttpBoundAssetAuthorityInputV1,
    HttpCrossAssetResolutionRequestV1,
    HttpCrossAssetSuppressionLedgerV1,
    resolve_authenticated_http_cross_asset,
)
from bundleInspector.core.progress import PipelineStage, ProgressTracker, StageProgress
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter
from bundleInspector.core.report_finalizer import (
    BUILTIN_COLLECTOR_TERMINAL_CODES,
    canonical_collector_terminal_code,
    correlation_graph_completeness_issue,
    finalize_report,
    is_canonical_report,
    mark_report_presentation_only,
    normalize_collector_terminal_issues,
)
from bundleInspector.core.resume_policy import (
    build_remote_resume_signature,
    build_stage_state_with_resume_signature,
    checkpoint_matches_resume_signature,
    embed_report_resume_signature,
    report_matches_resume_signature,
)
from bundleInspector.core.runtime_observation import (
    HTTP_REQUEST_EVIDENCE,
    HTTP_RESPONSE_EVIDENCE,
    MAX_IJSON_INTEGER,
    RUNTIME_EVIDENCE_VERSION,
    WEBSOCKET_EVIDENCE,
    RuntimeObservationState,
    canonical_origin_identity,
    canonical_runtime_url_identity,
    is_ijson_string,
    join_evidence_facts,
    mark_runtime_observation,
    normalize_evidence_facts,
    runtime_evidence_order_key,
    runtime_observation_marker,
)
from bundleInspector.core.safe_http import (
    build_pinned_transport,
    normalized_origin,
    origin_bound_auth_headers,
)
from bundleInspector.core.security import is_url_safe, ssrf_block_hint
from bundleInspector.core.semantic_sarg import SargMaterialization
from bundleInspector.core.text_decode import decode_js_bytes
from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.normalizer.beautify import Beautifier, NormalizationResult
from bundleInspector.normalizer.line_mapping import LineMapper
from bundleInspector.normalizer.sourcemap import SourceMapInfo, SourceMapResolver
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser, ParseResult
from bundleInspector.reporter.publication import (
    PublicationDegradedViewV1,
    PublicationFailureCode,
    PublicationFailureViewV1,
    PublicationPhase,
    SanitizedReportSnapshotV1,
    begin_publication_attempt,
    fail_publication_attempt,
    publication_result_for,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    AtomicReadLimitError,
    UnsafePathError,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobAccessError, JobRepository
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
    CompletenessIssue,
    CompletenessStatus,
    Finding,
    IntermediateRepresentation,
    JSAsset,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
    PipelineCheckpoint,
    Report,
    TerminalAnalysisPublicationSnapshotV1,
)

logger = structlog.get_logger()

_T = TypeVar("_T")
_ReferenceBodyKind = Literal["captured_bytes", "inline_utf8"]


class _ReferenceBodyUnavailable(Exception):
    """A valid descriptor names no readable authenticated body in this job store."""


class _ReferenceBodyIntegrityFailure(Exception):
    """Carries an exact artifact-integrity exception through a download worker."""

    def __init__(self, ref: JSReference, error: Exception) -> None:
        super().__init__(str(error))
        self.ref = ref
        self.error = error


@dataclass(frozen=True)
class _DecodedRuntimeEvidence:
    request_evidence: dict[tuple[str, str], frozenset[str]]
    websocket_evidence: dict[str, frozenset[str]]
    blocked_state_change_count: int = 0
    state_change_attempt_count: int = 0
    state_change_attempts_dropped: int = 0
    invalid: bool = False
    overflow: bool = False
    legacy_v1: bool = False

    @property
    def observed_requests(self) -> set[tuple[str, str]]:
        return {
            identity
            for identity, facts in self.request_evidence.items()
            if facts & HTTP_RESPONSE_EVIDENCE
        }

    @property
    def dispatched_requests(self) -> set[tuple[str, str]]:
        return {
            identity
            for identity, facts in self.request_evidence.items()
            if "request_dispatched" in facts
        }

    @property
    def observed_websockets(self) -> set[str]:
        return {
            identity
            for identity, facts in self.websocket_evidence.items()
            if "handshake_confirmed" in facts
        }

    @property
    def dispatched_websockets(self) -> set[str]:
        return {
            identity
            for identity, facts in self.websocket_evidence.items()
            if "request_sent" in facts
        }


@dataclass
class _CrawlCheckpointSchedule:
    """One geometric checkpoint schedule shared by every crawl event in a stage."""

    event_count: int = 0
    published_event_count: int = 0

    def advance(self) -> bool:
        self.event_count += 1
        if self.event_count & (self.event_count - 1):
            return False
        self.published_event_count = self.event_count
        return True

    def mark_forced(self) -> None:
        self.published_event_count = self.event_count

    @property
    def has_unpublished_events(self) -> bool:
        return self.event_count != self.published_event_count


_AssetAnalysisResult = tuple[
    int,
    bool,
    list[str],
    str | None,
    str | None,
    list[Finding],
    list[dict[str, Any]],
    dict[str, object],
    tuple[SargMaterialization, ...],
    dict[str, str] | None,
]

_ParseWorkerPayload = tuple[int, bytes, Any, Config]
_ParseWorkerResult = tuple[int, ParseResult]
_PARSE_WORKER: JSParser | None = None

_PARSE_STAGE_OUTCOMES_KEY = "parse_asset_stage_outcomes_v2"
_PARSE_STAGE_SOFT_FRONTIER_KEY = "parse_asset_stage_soft_frontier_v2"
_ANALYZE_STAGE_OUTCOMES_KEY = "analyze_asset_stage_outcomes_v2"
_ANALYZE_STAGE_SOFT_FRONTIER_KEY = "analyze_asset_stage_soft_frontier_v2"
_HTTP_AUTHORITY_RECORDS_KEY = "http_asset_authorities_v1"
_HTTP_AUTHORITY_INPUT_STATE_KEY = "http_authority_input_state_v1"
_HTTP_AUTHORITY_RESOLUTION_KEY = "http_authority_resolution_v1"


def _opaque_asset_stage_ref(job_id: str, asset_id: str, content_hash: str) -> str:
    """Bind scheduler state to an asset without serializing its URL or source."""
    digest = hashlib.sha256(
        f"asset-stage-v2\x00{job_id}\x00{asset_id}\x00{content_hash}".encode()
    ).hexdigest()
    return f"asset-{digest[:32]}"


def _asset_stage_complexity_estimate(content: bytes) -> int:
    """Return a cheap, bounded structural-work proxy without decoding source text."""
    structural_tokens = sum(
        content.count(token)
        for token in (b"{", b"}", b"(", b")", b"[", b"]", b";", b"=>")
    )
    return min(MAX_COMPLEXITY_ESTIMATE, structural_tokens)


def _coerce_asset_analysis_result(value: Any) -> _AssetAnalysisResult:
    """Accept the telemetry tuple and its legacy seven-field test/plugin boundary."""
    if not isinstance(value, tuple):
        raise TypeError("asset analysis worker returned a non-tuple result")
    if len(value) == 10:
        return value
    if len(value) == 9:
        return (*value, None)
    if len(value) == 7:
        return (*value, {}, (), None)
    raise ValueError("asset analysis worker returned an unexpected result shape")


def _init_parse_worker(config: Config) -> None:
    """Build one parser per isolated parse worker process."""
    global _PARSE_WORKER
    _PARSE_WORKER = JSParser.from_parser_config(
        config.parser,
        temp_dir=config.temp_dir,
    )


def _parse_asset_task(payload: _ParseWorkerPayload) -> _ParseWorkerResult:
    """Parse one asset entirely inside a killable worker process."""
    global _PARSE_WORKER
    index, content, language_hint, config = payload
    if _PARSE_WORKER is None:
        _init_parse_worker(config)
    assert _PARSE_WORKER is not None
    return (
        index,
        _PARSE_WORKER.parse(
            decode_js_bytes(content),
            language_hint=language_hint,
        ),
    )


def _terminate_process_pool(pool: ProcessPoolExecutor) -> None:
    """Terminate active workers before non-waiting shutdown after a bounded timeout."""
    processes = list((getattr(pool, "_processes", None) or {}).values())
    for process in processes:
        if process.is_alive():
            process.terminate()
    for process in processes:
        process.join(timeout=1)
    for process in processes:
        if process.is_alive():
            process.kill()
            process.join(timeout=1)
    pool.shutdown(wait=False, cancel_futures=True)


def _parallel_workers() -> int:
    """Worker count from BUNDLEINSPECTOR_PARALLEL (unset/1 = serial; 'auto' = cpu count)."""
    raw = os.environ.get("BUNDLEINSPECTOR_PARALLEL", "").strip().lower()
    if not raw or raw in ("0", "1"):
        return 1
    if raw == "auto":
        return max(1, os.cpu_count() or 1)
    try:
        return max(1, int(raw))
    except ValueError:
        return 1


async def _run_bounded_process_batches(
    task: Callable[[Any], Any],
    payloads: list[Any],
    *,
    workers: int,
    timeout: float,
    initializer: Callable[..., None],
    initargs: tuple[Any, ...],
) -> list[Any | BaseException]:
    """Run killable worker batches without timing work queued behind another asset.

    At most ``workers`` payloads are submitted at once.  A timeout therefore measures a
    payload that has an available worker slot, rather than time spent in an unbounded executor
    queue.  A timed-out batch is terminated before later payloads continue in a fresh pool.
    """
    if not payloads:
        return []

    loop = asyncio.get_running_loop()
    batch_size = max(1, min(workers, len(payloads)))
    payload_iter = iter(payloads)
    results: list[Any | BaseException] = []
    pool: ProcessPoolExecutor | None = None

    try:
        while True:
            batch = list(islice(payload_iter, batch_size))
            if not batch:
                break
            if pool is None:
                pool = ProcessPoolExecutor(
                    max_workers=batch_size,
                    initializer=initializer,
                    initargs=initargs,
                )

            try:
                futures = [loop.run_in_executor(pool, task, payload) for payload in batch]
            except BaseException as exc:
                doomed_pool, pool = pool, None
                await asyncio.to_thread(_terminate_process_pool, doomed_pool)
                results.extend(exc for _ in batch)
                continue

            try:
                done, pending = await asyncio.wait(futures, timeout=timeout)
            except BaseException:
                doomed_pool, pool = pool, None
                await asyncio.to_thread(_terminate_process_pool, doomed_pool)
                raise

            for future in futures:
                if future in pending:
                    future.cancel()
                    results.append(
                        TimeoutError(f"asset work exceeded {timeout:.3f}s")
                    )
                    continue
                try:
                    results.append(future.result())
                except BaseException as exc:
                    results.append(exc)

            if pending:
                doomed_pool, pool = pool, None
                await asyncio.to_thread(_terminate_process_pool, doomed_pool)
    finally:
        if pool is not None:
            await asyncio.to_thread(
                pool.shutdown,
                wait=True,
                cancel_futures=True,
            )

    return results


async def run_adaptive_resume_canary(
    plan_result: AdaptiveResumeCanaryPlanResultV1,
    *,
    task: Callable[[Any], Any],
    payloads: Mapping[str, Any],
    initializer: Callable[..., None],
    initargs: tuple[Any, ...],
    checkpoint_writer: Callable[[tuple[str, ...]], Awaitable[None]],
) -> AdaptiveResumeExecutionResultV1:
    """Execute only a verified pending-pass plan using the existing process executor.

    Every work item is submitted alone, so terminating a hard-timed-out process cannot discard a
    sibling asset. The supplied writer remains the checkpoint/storage authority; this canary only
    hands it the deterministic completed-work frontier and never serializes task payload/results.
    """
    if type(plan_result) is not AdaptiveResumeCanaryPlanResultV1:
        raise TypeError("plan_result_must_be_adaptive_resume_canary_plan")
    if plan_result.telemetry.status is not AdaptiveResumeCanaryStatus.READY:
        if plan_result.telemetry.status is AdaptiveResumeCanaryStatus.LEGACY:
            return closed_adaptive_resume_execution(
                plan_result,
                status=AdaptiveResumeCanaryStatus.LEGACY,
                reason=plan_result.telemetry.reason,
            )
        if plan_result.telemetry.status is AdaptiveResumeCanaryStatus.CONFLICT:
            return closed_adaptive_resume_execution(
                plan_result,
                status=AdaptiveResumeCanaryStatus.CONFLICT,
                reason=plan_result.telemetry.reason,
            )
        return closed_adaptive_resume_execution(
            plan_result,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=plan_result.telemetry.reason,
        )
    if plan_result.plan is None:
        return closed_adaptive_resume_execution(
            plan_result,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=AdaptiveResumeCanaryReason.PRODUCER_UNAVAILABLE,
        )
    expected_work_ids = tuple(item.work_id for item in plan_result.plan.work_items)
    if (
        not isinstance(payloads, Mapping)
        or set(payloads) != set(expected_work_ids)
        or any(type(work_id) is not str for work_id in payloads)
    ):
        return closed_adaptive_resume_execution(
            plan_result,
            status=AdaptiveResumeCanaryStatus.CONFLICT,
            reason=AdaptiveResumeCanaryReason.PAYLOAD_BINDING_CONFLICT,
        )
    if not callable(task) or not callable(initializer) or not callable(checkpoint_writer):
        return closed_adaptive_resume_execution(
            plan_result,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=AdaptiveResumeCanaryReason.EXECUTOR_UNAVAILABLE,
        )

    schedule = DurableCheckpointSchedule()
    completed_work_ids: list[str] = []
    timed_out_work_ids: list[str] = []
    failed_work_ids: list[str] = []
    output_results: list[Any] = []
    checkpoint_write_count = 0
    escalation_checkpoint_count: Literal[0, 1] = 0

    async def publish_frontier(*, escalation_boundary: bool = False) -> None:
        nonlocal checkpoint_write_count, escalation_checkpoint_count
        await checkpoint_writer(tuple(completed_work_ids))
        checkpoint_write_count += 1
        if schedule.has_unpublished_progress:
            schedule.acknowledge()
        if escalation_boundary:
            escalation_checkpoint_count = 1

    async def execute_item(work_id: str, hard_budget_ms: int) -> None:
        outcomes = await _run_bounded_process_batches(
            task,
            [payloads[work_id]],
            workers=1,
            timeout=hard_budget_ms / 1000,
            initializer=initializer,
            initargs=initargs,
        )
        if len(outcomes) != 1:
            raise RuntimeError("isolated adaptive executor returned an invalid outcome count")
        outcome = outcomes[0]
        if isinstance(outcome, TimeoutError):
            timed_out_work_ids.append(work_id)
        elif isinstance(outcome, BaseException):
            failed_work_ids.append(work_id)
        else:
            completed_work_ids.append(work_id)
            output_results.append(outcome)
            if schedule.observe():
                await publish_frontier()

    initial_items = tuple(
        item
        for item in plan_result.plan.work_items
        if item.queue is AdaptiveResumeQueueV1.INITIAL
    )
    escalation_items = tuple(
        item
        for item in plan_result.plan.work_items
        if item.queue is AdaptiveResumeQueueV1.ESCALATION
    )
    try:
        for item in initial_items:
            await execute_item(item.work_id, item.hard_budget_ms)
        if escalation_items:
            # The completed frontier is durable before soft-budget work enters escalation.
            await publish_frontier(escalation_boundary=True)
        for item in escalation_items:
            await execute_item(item.work_id, item.hard_budget_ms)
        if schedule.has_unpublished_progress:
            await publish_frontier()
    except Exception as exc:
        reason = (
            AdaptiveResumeCanaryReason.CHECKPOINT_WRITE_UNAVAILABLE
            if isinstance(exc, (OSError, IOError))
            else AdaptiveResumeCanaryReason.EXECUTOR_UNAVAILABLE
        )
        return closed_adaptive_resume_execution(
            plan_result,
            status=AdaptiveResumeCanaryStatus.UNAVAILABLE,
            reason=reason,
        )

    return completed_adaptive_resume_execution(
        plan_result,
        output_results=tuple(output_results),
        completed_work_ids=tuple(completed_work_ids),
        timed_out_work_ids=tuple(timed_out_work_ids),
        failed_work_ids=tuple(failed_work_ids),
        checkpoint_write_count=checkpoint_write_count,
        escalation_checkpoint_count=escalation_checkpoint_count,
    )


_STAGE_ORDER = [
    PipelineStage.CRAWL,
    PipelineStage.DOWNLOAD,
    PipelineStage.NORMALIZE,
    PipelineStage.PARSE,
    PipelineStage.ANALYZE,
    PipelineStage.CORRELATE,
    PipelineStage.CLASSIFY,
    PipelineStage.REPORT,
]
_MAX_SOURCEMAP_PROVENANCE_BASES = 64
_MAX_SUPPLEMENTAL_SOURCE_BYTES = 20 * 1024 * 1024
_RUNTIME_CHECKPOINT_KEY = "runtime_observation"
_RUNTIME_CHECKPOINT_VERSION = RUNTIME_EVIDENCE_VERSION
_CRAWL_IN_PROGRESS_CHECKPOINT_KEYS = (
    "crawl_in_progress_seed",
    "crawl_in_progress_phase",
    "crawl_in_progress_ref_count",
)
_CRAWL_TRANSIENT_CHECKPOINT_KEYS = (
    *_CRAWL_IN_PROGRESS_CHECKPOINT_KEYS,
    "crawl_seed_phase_states",
)
_DOWNLOAD_REF_KEYS_VERSION = 1
_DOWNLOAD_REF_KEYS_STATE_KEY = "download_complete_ref_keys"
_DOWNLOAD_REF_KEYS_VERSION_STATE_KEY = "download_complete_ref_keys_version"
_CAP_LOSS_LEDGER_CHECKPOINT_KEY = "_cap_loss_ledger"
_CAP_LOSS_LEDGER_VERSION = 1
_CAP_LOSS_FINGERPRINT_DOMAIN = b"bundleInspector:permanent-cap-loss-unit:v1\0"
_CAP_CODE_FINGERPRINT_DOMAIN = b"bundleInspector:collector-cap-code:v1\0"
_CAP_CODE_CANONICAL_VERSION = 1
_CAP_CODE_CANONICAL_DETAIL_KEY = "_collector_cap_code_version"
_CAP_CODE_CANONICAL_GROUP_KEY = "code_version"
_EXTERNAL_CAP_CODE_PREFIX = "collector_cap_external_"
_MAX_CAP_LOSS_LEDGER_GROUPS = 256
_MAX_CAP_LOSS_LEDGER_ENTRIES = 4096
_MAX_COLLECTOR_TELEMETRY_RECORDS = MAX_COMPLETENESS_STATUS_CODES
_MAX_COLLECTOR_RAW_CODE_CHARS = 4096
_MAX_COLLECTOR_RAW_PHASE_CHARS = 1024
_MAX_COLLECTOR_IDENTITY_CHARS = 16_384
_MAX_COLLECTOR_CODE_LENGTH = 160
_MAX_COLLECTOR_PHASE_LENGTH = 80
_MAX_COLLECTOR_COUNTER = MAX_COMPLETENESS_COUNTER
_MAX_COLLECTOR_EVENT_COUNTER = (
    _MAX_COLLECTOR_COUNTER // _MAX_COLLECTOR_TELEMETRY_RECORDS
)
_MAX_CHECKPOINT_RUNTIME_REQUESTS = MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS
_MAX_CHECKPOINT_RUNTIME_WEBSOCKETS = MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS
_MAX_CHECKPOINT_RUNTIME_URL_LENGTH = 8192
_MAX_CHECKPOINT_HTTP_METHOD_LENGTH = 32
_MAX_CHECKPOINT_CRAWL_FRONTIERS = 4096
_HTTP_METHOD_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)
_COLLECTOR_IDENTIFIER_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-"
)
_LEGACY_COLLECTOR_CAP_PHASES = {
    "static_max_pages_reached": frozenset({"static"}),
    "static_page_link_limit": frozenset({"static"}),
    "headless_route_discovery_limit": frozenset({"headless"}),
    "headless_route_exploration_limit": frozenset({"headless"}),
    "headless_interactive_element_limit": frozenset({"headless"}),
    "headless_max_pages_reached": frozenset({"headless"}),
    "headless_page_link_limit": frozenset({"headless"}),
    "headless_browser_link_limit": frozenset({"headless"}),
}
_BUILTIN_COLLECTOR_CAP_CODES = frozenset({
    *_LEGACY_COLLECTOR_CAP_PHASES,
    "crawl_cap_reached",
    "collector_cap_invalid",
})
_BUILTIN_COLLECTOR_TERMINAL_CODES = BUILTIN_COLLECTOR_TERMINAL_CODES
_RETRY_BARRIER_BY_ISSUE_STAGE = {
    PipelineStage.CRAWL.value: "",
    PipelineStage.DOWNLOAD.value: PipelineStage.CRAWL.value,
    PipelineStage.NORMALIZE.value: PipelineStage.DOWNLOAD.value,
    PipelineStage.PARSE.value: PipelineStage.NORMALIZE.value,
    PipelineStage.ANALYZE.value: PipelineStage.NORMALIZE.value,
}


class Orchestrator:
    """
    Pipeline orchestrator.

    Coordinates all stages of JS analysis:
    1. Crawl - Discover JS URLs
    2. Download - Fetch JS content
    3. Normalize - Beautify and resolve sourcemaps
    4. Parse - Build AST and IR
    5. Analyze - Run detection rules
    6. Correlate - Build relationship graph
    7. Classify - Assign risk scores
    8. Report - Generate output
    """

    def __init__(self, config: Config):
        self.config = config
        self.progress = ProgressTracker()
        self.dedup = DedupCache()

        # Initialize components
        self.scope = ScopePolicy(config.scope)
        self.beautifier = Beautifier()
        self.parser = JSParser.from_parser_config(config.parser, temp_dir=config.temp_dir)
        self.ir_builder = IRBuilder.from_parser_config(config.parser)
        self.rule_engine = RuleEngine(config.rules)
        self.correlator = Correlator()
        self.classifier = RiskClassifier()
        # Light per-asset analyzer (parse->IR->rules->annotate->map). Same 4 collaborators;
        # workers import it directly (asset_analysis) to avoid the playwright/httpx stack.
        self._analyzer = AssetAnalyzer(
            self.parser, self.ir_builder, self.rule_engine, self.dedup
        )

        # Initialize rate limiter
        self.rate_limiter = AdaptiveRateLimiter(
            base_interval=config.crawler.rate_limit,
            max_concurrent=config.crawler.max_concurrent,
            per_domain=True,
        )

        # Runtime storage
        self.job_id = config.job_id or str(uuid.uuid4())
        self.config.job_id = self.job_id
        self._artifact_store: ArtifactStore | None = None
        self._finding_store: FindingStore | None = None
        self._storage_owned: bool | None = None
        self._init_storage()

        # State
        self._seed_urls: list[str] = []
        self._assets: list[JSAsset] = []
        self._findings: list[Finding] = []
        self._parse_results: dict[str, Any] = {}  # content_hash -> parse result
        self._download_client: httpx.AsyncClient | None = None
        self._line_mappers: dict[str, LineMapper] = {}
        self._sourcemaps: dict[str, SourceMapInfo] = {}
        self._normalize_heartbeat_seconds: float = 5.0
        self._resume_signature = build_remote_resume_signature(config)
        # enh2: xhr/fetch URLs the app actually called at runtime -- baseline for
        # dormant/hidden endpoint detection (declared in JS but never exercised).
        self._observed_requests: set[tuple[str, str]] = set()
        self._request_evidence: dict[tuple[str, str], frozenset[str]] = {}
        self._dispatched_requests: set[tuple[str, str]] = set()
        self._inconclusive_requests: set[tuple[str, str]] = set()
        self._runtime_observation_state: RuntimeObservationState = "not_collected"
        self._runtime_observation_invalid = False
        self._runtime_observation_truncated = False
        self._blocked_state_change_count = 0
        self._state_change_attempt_count = 0
        self._state_change_attempts_dropped = 0
        self._resume_missing_asset_hashes: set[str] = set()
        self._resume_missing_normalized_hashes: set[str] = set()
        self._resume_missing_ast_hashes: set[str] = set()
        self._resume_rebuilt_ast_hashes: set[str] = set()
        # enh7: WebSocket URLs opened at runtime -- baseline for runtime endpoint surfacing.
        self._observed_websockets: set[str] = set()
        self._websocket_evidence: dict[str, frozenset[str]] = {}
        self._dispatched_websockets: set[str] = set()
        # DQ-C06: transient (retryable) crawl-phase failures that must NOT be frozen as a complete
        # checkpoint; surfaced as report warnings so lost coverage is visible instead of a silent 0.
        self._crawl_warnings: list[str] = []
        # DQ-C06: seed URL -> phases left incomplete by a transient failure this run. A seed with any
        # incomplete phase is kept PARTIAL (not marked complete) so --resume actually re-runs only the
        # failed phase instead of skipping the seed wholesale.
        self._incomplete_crawl_phases: dict[str, set[str]] = {}
        self._checkpoint_snapshot: PipelineCheckpoint | None = None
        # Each value is the latest stage that is safe to claim complete while a retryable failure
        # remains. An empty string means crawl itself is incomplete; "crawl" means download is.
        self._retry_barriers: set[str] = set()
        self._completeness_issues: list[CompletenessIssue] = []
        self._restored_issue_ids: set[int] = set()
        self._restored_retryable_issue_ids: set[int] = set()
        self._resolved_retryable_stages: set[str] = set()
        self._permanent_cap_loss_ledger: dict[
            tuple[str, str],
            dict[str, dict[str, int]],
        ] = {}
        self._permanent_cap_loss_floor: dict[
            tuple[str, str],
            dict[str, int],
        ] = {}
        self._permanent_cap_loss_unknown: dict[tuple[str, str], int] = {}
        self._crawl_stage_state: dict[str, Any] = {}
        self._download_stage_state: dict[str, Any] = {}
        self._normalize_stage_state: dict[str, Any] = {}
        self._parse_stage_state: dict[str, Any] = {}
        self._analyze_stage_state: dict[str, Any] = {}
        # Raw-free, process-local analyzer authority. It is consumed by later proof builders only
        # and is never copied into checkpoints, reports, findings, or public telemetry.
        self._semantic_sarg_materializations: dict[str, SargMaterialization] = {}
        self._semantic_sarg_conflicts: set[str] = set()
        # Authenticated HTTP phase-two input is checkpoint-owned and raw-free. The derived key is
        # process-local; only canonical envelopes plus their trusted expected MACs are persisted.
        self._http_authority_binding_key: bytes | None = None
        self._http_authority_wiring_active = False
        self._http_authority_records: dict[str, HttpBoundAssetAuthorityInputV1] = {}
        self._http_authority_record_conflict = False
        self._http_authority_output_capped = False
        self._http_suppression_ledger: HttpCrossAssetSuppressionLedgerV1 | None = None
        self._checkpoint_lock = asyncio.Lock()

    def _init_storage(self) -> None:
        """Initialize persistent stores for the current job."""
        try:
            repository = JobRepository(self.config.cache_dir)
            job_root, owned = repository.prepare_job(
                self.job_id,
                "local",
                create=True,
                allow_legacy=True,
            )
            if job_root is None:
                raise JobAccessError("job storage is unavailable")
        except (AtomicCommitError, JobAccessError, UnsafePathError, ValueError):
            raise
        except Exception as e:
            logger.warning("storage_init_error", error=str(e))
            return

        if not owned:
            logger.warning("legacy_job_owner_missing", job_id=self.job_id)
        try:
            self._artifact_store = ArtifactStore(job_root / "artifacts")
            self._finding_store = FindingStore(job_root)
            self._storage_owned = owned
        except (AtomicCommitError, UnsafePathError, ValueError):
            raise
        except OSError as e:
            logger.warning("storage_init_error", error=str(e))
            self._artifact_store = None
            self._finding_store = None
        except Exception as e:
            logger.warning("storage_init_error", error=str(e))
            self._artifact_store = None
            self._finding_store = None

    async def run(self, seed_urls: list[str]) -> Report:
        """
        Run the full analysis pipeline.

        Args:
            seed_urls: URLs to analyze

        Returns:
            Report with all findings
        """
        self.progress.started_at = datetime.now(timezone.utc)
        self._seed_urls = list(seed_urls)

        # Initialize scope from seed URLs
        for url in seed_urls:
            self.scope.config.add_seed_domain(url)
        # Recompile scope patterns after adding seed domains
        self.scope.recompile()

        try:
            checkpoint = await self._load_checkpoint(seed_urls)

            # Stage 1: Crawl
            if checkpoint and self._stage_at_least(checkpoint.stage, PipelineStage.CRAWL):
                js_refs = checkpoint.js_refs
            else:
                partial_crawl_refs = list(checkpoint.js_refs) if checkpoint else []
                crawl_complete_seeds = set((checkpoint.stage_state or {}).get("crawl_complete_seeds", [])) if checkpoint else set()
                crawl_complete_seed_phases = (
                    {
                        url: set(phases)
                        for url, phases in ((checkpoint.stage_state or {}).get("crawl_complete_seed_phases", {}) or {}).items()
                        if isinstance(url, str) and isinstance(phases, list)
                    }
                    if checkpoint else {}
                )
                crawl_seed_phase_states = (
                    self._parse_crawl_phase_states((checkpoint.stage_state or {}).get("crawl_seed_phase_states", {}))
                    if checkpoint else {}
                )
                js_refs = await self._stage_crawl(
                    seed_urls,
                    partial_crawl_refs,
                    crawl_complete_seeds,
                    crawl_complete_seed_phases,
                    crawl_seed_phase_states,
                )
                if "" not in self._retry_barriers:
                    self._resolve_restored_retryable_stage(PipelineStage.CRAWL.value)
                crawl_stage = PipelineStage.CRAWL if "" not in self._retry_barriers else ""
                await self._store_checkpoint(
                    crawl_stage,
                    seed_urls,
                    js_refs=js_refs,
                    stage_state=self._crawl_stage_state,
                )

            durable_normalized_hashes = (
                set(
                    (checkpoint.stage_state or {}).get(
                        "normalize_complete_hashes",
                        [],
                    )
                )
                if checkpoint
                else set()
            )
            restored_assets = (
                await self._restore_assets(
                    checkpoint.asset_hashes,
                    durable_normalized_hashes,
                )
                if checkpoint
                else []
            )
            restored_hashes = {
                asset.content_hash
                for asset in restored_assets
                if asset.content_hash
            }
            missing_metadata_hashes = (
                self._resume_missing_asset_hashes - restored_hashes
            )
            replayable_missing_hashes: set[str] = set()
            for asset in restored_assets:
                if (
                    asset.content_hash
                    not in self._resume_missing_asset_hashes
                ):
                    continue
                asset_resource_ids = {
                    self.dedup.resource_url_identity(asset.url),
                    *(
                        self.dedup.resource_url_identity(item.url)
                        for item in asset.provenance
                    ),
                }
                for ref in js_refs:
                    variant_kind, content_digest = (
                        self._ref_variant_identity(ref)
                    )
                    if (
                        (
                            variant_kind != "bodyless"
                            and content_digest == asset.content_hash
                        )
                        or self.dedup.resource_url_identity(ref.url)
                        in asset_resource_ids
                    ):
                        replayable_missing_hashes.add(
                            asset.content_hash
                        )
                        break
            missing_download_work = bool(
                replayable_missing_hashes
                or (missing_metadata_hashes and js_refs)
            )

            # Stage 2: Download. A stage marker cannot outlive either the asset metadata or the
            # original source bytes it names.
            download_reexecuted = False
            download_checkpoint_valid = bool(
                checkpoint
                and self._stage_at_least(
                    checkpoint.stage,
                    PipelineStage.DOWNLOAD,
                )
                and not missing_download_work
            )
            if download_checkpoint_valid:
                assets = restored_assets
            else:
                completed_download_refs = (
                    self._download_completion_tokens_from_state(
                        checkpoint.stage_state
                    )
                    if checkpoint and not missing_download_work
                    else set()
                )
                assets = await self._stage_download(
                    js_refs,
                    [
                        asset
                        for asset in restored_assets
                        if asset.content_hash
                        not in replayable_missing_hashes
                    ],
                    completed_download_refs,
                )
                download_reexecuted = True
                if PipelineStage.CRAWL.value not in self._retry_barriers:
                    self._resolve_restored_retryable_stage(
                        PipelineStage.DOWNLOAD.value
                    )

            # Stage 3: Normalize. Only a committed normalize marker authorizes loading the
            # beautified source; stale metadata alone must replay the original bytes.
            normalize_reexecuted = False
            normalize_checkpoint_valid = bool(
                checkpoint
                and self._stage_at_least(
                    checkpoint.stage,
                    PipelineStage.NORMALIZE,
                )
                and not download_reexecuted
                and not self._resume_missing_normalized_hashes
            )
            if normalize_checkpoint_valid:
                assert checkpoint is not None
                self._restore_checkpoint_mappings(checkpoint)
            else:
                partial_normalized_hashes = durable_normalized_hashes.difference(
                    self._resume_missing_asset_hashes,
                    self._resume_missing_normalized_hashes,
                )
                partial_normalized_hashes.intersection_update(
                    asset.content_hash for asset in assets
                )
                if checkpoint and partial_normalized_hashes:
                    self._restore_checkpoint_mappings(checkpoint)
                await self._stage_normalize(
                    assets,
                    partial_normalized_hashes,
                )
                normalize_reexecuted = True
                normalized_hashes = set(
                    self._normalize_stage_state.get(
                        "normalize_complete_hashes",
                        [],
                    )
                )
                if {
                    asset.content_hash for asset in assets
                }.issubset(normalized_hashes):
                    self._retry_barriers.discard(
                        PipelineStage.DOWNLOAD.value
                    )
                    self._resolve_restored_retryable_stage(
                        PipelineStage.NORMALIZE.value
                    )

            # Stage 4: Parse
            parse_reexecuted = False
            upstream_reexecuted = download_reexecuted or normalize_reexecuted
            if (
                checkpoint
                and self._stage_at_least(
                    checkpoint.stage,
                    PipelineStage.ANALYZE,
                )
                and not upstream_reexecuted
                and not self._resume_missing_asset_hashes
            ):
                # Findings from a completed analysis checkpoint are already the durable analysis
                # artifact. AST recovery is required only while analysis is still outstanding.
                pass
            elif (
                checkpoint
                and self._stage_at_least(
                    checkpoint.stage,
                    PipelineStage.PARSE,
                )
                and not upstream_reexecuted
            ):
                await self._restore_parse_results(assets)
                unavailable_source_hashes = {
                    asset.content_hash
                    for asset in assets
                    if asset.content_hash
                    in self._resume_missing_asset_hashes
                }
                for content_hash in unavailable_source_hashes:
                    self._parse_results.pop(content_hash, None)
                self._resume_missing_ast_hashes.update(
                    unavailable_source_hashes
                )
                if self._resume_missing_ast_hashes:
                    await self._stage_parse(
                        assets,
                        set(self._parse_results),
                    )
                    parse_reexecuted = True
            else:
                partial_parse_hashes = (
                    set(
                        (checkpoint.stage_state or {}).get(
                            "parse_complete_hashes",
                            [],
                        )
                    )
                    if checkpoint and not upstream_reexecuted
                    else set()
                )
                if partial_parse_hashes:
                    await self._restore_parse_results(
                        assets,
                        partial_parse_hashes,
                    )
                if checkpoint:
                    self._resume_missing_ast_hashes.update(
                        asset.content_hash
                        for asset in assets
                        if asset.content_hash not in partial_parse_hashes
                        and not self._asset_parse_source_available(asset)
                    )
                await self._stage_parse(assets, partial_parse_hashes)
                parse_reexecuted = True
            if parse_reexecuted:
                parsed_hashes = set(
                    self._parse_stage_state.get("parse_complete_hashes", [])
                )
                if {
                    asset.content_hash for asset in assets
                }.issubset(parsed_hashes):
                    self._retry_barriers.discard(
                        PipelineStage.NORMALIZE.value
                    )
                    self._resolve_restored_retryable_stage(
                        PipelineStage.PARSE.value
                    )

            # Parsed static/dynamic imports can reveal modules absent from the page/manifest crawl.
            # Expand download -> normalize -> parse to a deterministic fixed point before analysis.
            js_refs, assets = await self._expand_dependency_frontier(js_refs, assets)

            # Stage 5: Analyze
            invalid_resumed_analysis = bool(
                upstream_reexecuted
                or parse_reexecuted
                or self._resume_missing_asset_hashes
                or self._resume_missing_ast_hashes
                or (
                    checkpoint is not None
                    and self._stage_at_least(checkpoint.stage, PipelineStage.ANALYZE)
                    and not self._checkpoint_http_resolution_is_terminal(checkpoint)
                )
            )
            if (
                checkpoint
                and self._stage_at_least(checkpoint.stage, PipelineStage.ANALYZE)
                and not invalid_resumed_analysis
            ):
                findings = checkpoint.findings
                self._findings = findings
            else:
                partial_findings = (
                    list(checkpoint.findings)
                    if checkpoint and not invalid_resumed_analysis
                    else []
                )
                if (
                    checkpoint
                    and not invalid_resumed_analysis
                    and self._stage_at_least(
                        checkpoint.stage,
                        PipelineStage.ANALYZE,
                    )
                ):
                    analyzed_hashes = {asset.content_hash for asset in assets}
                else:
                    analyzed_hashes = set(
                        (checkpoint.stage_state or {}).get("analyze_complete_hashes", [])
                    ) if checkpoint and not invalid_resumed_analysis else set()
                analyzed_hashes.difference_update(self._resume_missing_ast_hashes)
                if self._resume_rebuilt_ast_hashes:
                    partial_findings = [
                        finding
                        for finding in partial_findings
                        if finding.evidence.file_hash not in self._resume_rebuilt_ast_hashes
                    ]
                findings = await self._stage_analyze(assets, partial_findings, analyzed_hashes)
                completed_analysis_hashes = set(
                    self._analyze_stage_state.get("analyze_complete_hashes", [])
                )
                if {asset.content_hash for asset in assets}.issubset(
                    completed_analysis_hashes
                ):
                    self._retry_barriers.discard(PipelineStage.NORMALIZE.value)
                    self._resolve_restored_retryable_stage(PipelineStage.ANALYZE.value)

            # Stage 6: Correlate
            graph = await self._stage_correlate(findings)

            # Stage 7: Classify
            await self._stage_classify(findings, graph)

            terminal_analysis_snapshot = await self._capture_terminal_analysis_snapshot(
                seed_urls,
                assets,
                findings,
                graph,
            )

            # Stage 8: Report
            report = await self._stage_report(
                seed_urls,
                assets,
                findings,
                graph,
                terminal_analysis_snapshot=terminal_analysis_snapshot,
            )

            self.progress.complete()
            return report

        except Exception as e:
            logger.error("pipeline_error", error=str(e))
            raise

    async def _load_checkpoint(self, seed_urls: list[str]) -> PipelineCheckpoint | None:
        """Load a pipeline checkpoint for the current job when resuming."""
        if not self.config.resume or not self._finding_store:
            return None

        try:
            checkpoint = await self._finding_store.get_checkpoint()
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("checkpoint_load_error", job_id=self.job_id, error=str(e))
            return None

        if checkpoint is not None and checkpoint_matches_resume_signature(
            checkpoint,
            expected_job_id=self.job_id,
            seed_urls=seed_urls,
            expected_signature=self._resume_signature,
        ):
            checkpoint = await self._migrate_checkpoint_reference_bodies(
                checkpoint
            )
            checkpoint = await self._validate_checkpoint_reference_bodies(
                checkpoint,
                seed_urls,
            )
            checkpoint = self._migrate_legacy_bodyless_headless_checkpoint(
                checkpoint,
                seed_urls,
            )
            self._restore_runtime_checkpoint_state(checkpoint.stage_state)
            self._restore_cap_loss_ledger(checkpoint.stage_state)
            frontier_by_phase: dict[str | None, bool] = {}
            restored_issues = normalize_collector_terminal_issues(
                checkpoint.completeness.issues
            )
            for issue in restored_issues:
                restored_details = dict(issue.details)
                restored_retryable = issue.retryable
                restored_code = issue.code
                if (
                    "resumable_frontier" not in restored_details
                    and "recovery_class" not in restored_details
                    and self._is_markerless_legacy_collector_cap(
                        issue,
                        restored_details,
                    )
                ):
                    # Checkpoints predating recovery markers stored only aggregate cap counters.
                    # Promote only exact built-in collector cap shapes; arbitrary numeric
                    # completeness issues must retain their original identity.
                    restored_retryable = False
                    restored_details["resumable_frontier"] = False
                    restored_details["recovery_class"] = "permanent_loss"
                if "resumable_frontier" in restored_details:
                    # Older checkpoints trusted the collector's resumable flag even when no
                    # pending work was serialized. Recovery is valid only when the checkpoint
                    # itself carries a concrete frontier.
                    phase = restored_details.get("phase")
                    phase_name = phase if isinstance(phase, str) else None
                    if phase_name not in frontier_by_phase:
                        frontier_by_phase[phase_name] = (
                            self._checkpoint_has_pending_crawl_frontier(
                                checkpoint.stage_state,
                                phase_name=phase_name,
                            )
                        )
                    restored_retryable = (
                        bool(restored_details.get("resumable_frontier"))
                        and frontier_by_phase[phase_name]
                    )
                    restored_details["resumable_frontier"] = restored_retryable
                    restored_details["recovery_class"] = (
                        "retryable_frontier"
                        if restored_retryable
                        else "permanent_loss"
                    )
                restored = CompletenessIssue(
                    code=restored_code,
                    stage=issue.stage,
                    message=issue.message,
                    retryable=restored_retryable,
                    affected_count=max(0, issue.affected_count),
                    details=restored_details,
                )
                self._restore_legacy_cap_loss_floor(restored)
                if (
                    restored.retryable
                    and restored.stage in self._resolved_retryable_stages
                ):
                    continue
                key = self._completeness_issue_key(restored)
                if any(
                    self._completeness_issue_key(existing) == key
                    for existing in self._completeness_issues
                ):
                    # A caller may probe the same durable checkpoint more than once. Rehydration is
                    # idempotent; only newly observed events during execution are additive.
                    continue
                self._completeness_issues.append(restored)
                self._restored_issue_ids.add(id(restored))
                if restored.retryable:
                    self._restored_retryable_issue_ids.add(id(restored))

            active_retryable_stages = {
                issue.stage
                for issue in self._completeness_issues
                if issue.retryable
                and issue.stage not in self._resolved_retryable_stages
            }
            for stage in active_retryable_stages:
                barrier = _RETRY_BARRIER_BY_ISSUE_STAGE.get(stage)
                if barrier is not None:
                    self._retry_barriers.add(barrier)

            effective_stage = self._effective_checkpoint_stage(checkpoint.stage)
            if active_retryable_stages or effective_stage != checkpoint.stage:
                resumed_state = dict(checkpoint.stage_state)
                resumed_findings = list(checkpoint.findings)
                if PipelineStage.NORMALIZE.value in active_retryable_stages:
                    resumed_state["normalize_complete_hashes"] = []
                    resumed_state["analyze_complete_hashes"] = []
                    resumed_findings = []
                if PipelineStage.PARSE.value in active_retryable_stages:
                    resumed_state["parse_complete_hashes"] = []
                    resumed_state["analyze_complete_hashes"] = []
                    resumed_findings = []
                if PipelineStage.ANALYZE.value in active_retryable_stages:
                    resumed_state["analyze_complete_hashes"] = []
                    resumed_findings = []
                checkpoint = checkpoint.model_copy(
                    update={
                        "stage": effective_stage,
                        "stage_state": resumed_state,
                        "findings": resumed_findings,
                        "terminal_analysis_snapshot": None,
                    },
                    deep=True,
                )
            self._checkpoint_snapshot = checkpoint
            return checkpoint
        return None

    async def _store_checkpoint(
        self,
        stage: PipelineStage | str,
        seed_urls: list[str],
        js_refs: list[JSReference] | None = None,
        assets: list[JSAsset] | None = None,
        findings: list[Finding] | None = None,
        stage_state: dict[str, Any] | None = None,
        terminal_analysis_snapshot: TerminalAnalysisPublicationSnapshotV1 | None = None,
    ) -> None:
        """Atomically merge and persist checkpoint state from concurrent callbacks."""
        if not self._finding_store:
            return
        async with self._checkpoint_lock:
            await self._store_checkpoint_unlocked(
                stage,
                seed_urls,
                js_refs=js_refs,
                assets=assets,
                findings=findings,
                stage_state=stage_state,
                terminal_analysis_snapshot=terminal_analysis_snapshot,
            )

    async def _store_checkpoint_unlocked(
        self,
        stage: PipelineStage | str,
        seed_urls: list[str],
        js_refs: list[JSReference] | None = None,
        assets: list[JSAsset] | None = None,
        findings: list[Finding] | None = None,
        stage_state: dict[str, Any] | None = None,
        terminal_analysis_snapshot: TerminalAnalysisPublicationSnapshotV1 | None = None,
    ) -> None:
        """Persist a stage checkpoint for later resume."""
        if not self._finding_store:
            return

        requested_stage = stage.value if isinstance(stage, PipelineStage) else str(stage)
        stage_value = self._effective_checkpoint_stage(requested_stage)
        previous = self._checkpoint_snapshot
        if previous:
            previous_stage = self._effective_checkpoint_stage(previous.stage)
            if self._stage_index(previous_stage) > self._stage_index(stage_value):
                stage_value = previous_stage

        merged_state = dict(previous.stage_state if previous else {})
        merged_state.pop("_resume_signature", None)
        if stage_state:
            # Top-level keys are independently owned by stages. Replace the supplied value in full
            # (including an empty mapping, which intentionally clears stale nested resume state),
            # while retaining progress keys from every other stage.
            if "crawl_complete_seeds" in stage_state:
                for key in _CRAWL_TRANSIENT_CHECKPOINT_KEYS:
                    if key not in stage_state:
                        merged_state.pop(key, None)
            merged_state.update(stage_state)
        merged_state[_RUNTIME_CHECKPOINT_KEY] = self._build_runtime_checkpoint_state()
        if (
            self._permanent_cap_loss_ledger
            or self._permanent_cap_loss_floor
            or self._permanent_cap_loss_unknown
        ):
            merged_state[_CAP_LOSS_LEDGER_CHECKPOINT_KEY] = (
                self._build_cap_loss_ledger_checkpoint_state()
            )
        else:
            merged_state.pop(_CAP_LOSS_LEDGER_CHECKPOINT_KEY, None)

        checkpoint_refs = await self._seal_reference_bodies(
            list(js_refs) if js_refs is not None
            else list(previous.js_refs) if previous else []
        )
        checkpoint = PipelineCheckpoint(
            schema_version=2,
            job_id=self.job_id,
            seed_urls=seed_urls,
            stage=stage_value,
            js_refs=checkpoint_refs,
            asset_hashes=(
                [asset.content_hash for asset in assets if asset.content_hash]
                if assets is not None
                else list(previous.asset_hashes) if previous else []
            ),
            line_mappers={
                content_hash: mapper.to_dict()
                for content_hash, mapper in self._line_mappers.items()
            },
            sourcemaps={
                content_hash: sourcemap.to_dict()
                for content_hash, sourcemap in self._sourcemaps.items()
            },
            findings=(list(findings) if findings is not None
                      else list(previous.findings) if previous else []),
            stage_state=build_stage_state_with_resume_signature(
                merged_state,
                self._resume_signature,
            ),
            completeness=self._build_completeness(),
            terminal_analysis_snapshot=terminal_analysis_snapshot,
        )

        await self._finding_store.store_checkpoint(checkpoint)
        self._checkpoint_snapshot = checkpoint

    @staticmethod
    def _stage_index(stage: str) -> int:
        lookup = {item.value: index for index, item in enumerate(_STAGE_ORDER)}
        return lookup.get(stage, -1)

    def _effective_checkpoint_stage(self, requested_stage: str) -> str:
        if not self._retry_barriers:
            return requested_stage
        barrier = min(self._retry_barriers, key=self._stage_index)
        if self._stage_index(requested_stage) > self._stage_index(barrier):
            return barrier
        return requested_stage

    def _add_completeness_issue(
        self,
        *,
        code: str,
        stage: str,
        message: str,
        retryable: bool = False,
        affected_count: int = 0,
        details: dict[str, Any] | None = None,
        bounded_collector_fan_in: bool = False,
    ) -> None:
        issue = CompletenessIssue(
            code=code,
            stage=stage,
            message=message,
            retryable=retryable,
            affected_count=max(0, affected_count),
            details=details or {},
        )
        if issue.retryable:
            # A newly observed retryable failure is authoritative for this attempt. Do not add its
            # count to the historical count restored from an earlier attempt.
            self._resolved_retryable_stages.discard(issue.stage)
            self._discard_restored_retryable_issues(issue.stage)
        key = self._completeness_issue_key(issue)
        existing = next(
            (
                item
                for item in self._completeness_issues
                if self._completeness_issue_key(item) == key
            ),
            None,
        )
        if existing is None:
            self._completeness_issues.append(issue)
            return

        self._merge_completeness_issue_values(
            existing,
            issue,
            accumulate=True,
            bounded_collector_fan_in=bounded_collector_fan_in,
        )

    @staticmethod
    def _completeness_issue_key(
        issue: CompletenessIssue,
    ) -> tuple[str, str, str, bool | None]:
        """Separate cap recovery classes while preserving legacy aggregation elsewhere."""
        recovery_class = issue.details.get("recovery_class")
        recovery_identity = (
            issue.retryable
            if recovery_class in {"retryable_frontier", "permanent_loss"}
            else None
        )
        return (issue.code, issue.stage, issue.message, recovery_identity)

    @classmethod
    def _collector_terminal_fan_in_statuses(
        cls,
        issue: CompletenessIssue,
    ) -> list[int] | None:
        details = issue.details
        phase = details.get("phase")
        affected = cls._bounded_nonnegative_int(issue.affected_count)
        failure_count = cls._bounded_nonnegative_int(details.get("failure_count"))
        raw_statuses = details.get("status_codes")
        if (
            issue.stage != PipelineStage.CRAWL.value
            or issue.retryable
            or not isinstance(phase, str)
            or not phase
            or len(phase) > _MAX_COLLECTOR_PHASE_LENGTH
            or issue.message
            != (
                f"Crawl phase {phase!r} lost coverage because one or more requests "
                "were terminally rejected"
            )
            or set(details) != {"phase", "failure_count", "status_codes"}
            or affected is None
            or affected == 0
            or failure_count != affected
            or not isinstance(raw_statuses, list)
            or len(raw_statuses) > _MAX_COLLECTOR_TELEMETRY_RECORDS
        ):
            return None
        statuses: list[int] = []
        for raw_status in raw_statuses:
            status = cls._bounded_nonnegative_int(raw_status)
            if status is None:
                return None
            statuses.append(status)
        return statuses

    @classmethod
    def _collector_cap_fan_in_metrics(
        cls,
        issue: CompletenessIssue,
    ) -> dict[str, int] | None:
        details = issue.details
        required = {
            "phase",
            "event_count",
            "discovered",
            "retained",
            "dropped",
            "resumable_frontier",
            "recovery_class",
            _CAP_CODE_CANONICAL_DETAIL_KEY,
        }
        optional = {
            "truncated",
            "truncated_candidates_lower_bound",
            "truncated_candidates_unknown",
        }
        if not required.issubset(details) or not set(details).issubset(
            required | optional
        ):
            return None
        phase = details.get("phase")
        recovery_class = details.get("recovery_class")
        if (
            issue.stage != PipelineStage.CRAWL.value
            or not isinstance(phase, str)
            or not phase
            or len(phase) > _MAX_COLLECTOR_PHASE_LENGTH
            or issue.message
            != f"Crawl phase {phase!r} reached a deterministic collection cap"
            or recovery_class not in {"permanent_loss", "retryable_frontier"}
            or details.get("resumable_frontier") is not issue.retryable
            or (issue.retryable and recovery_class != "retryable_frontier")
            or (not issue.retryable and recovery_class != "permanent_loss")
            or details.get(_CAP_CODE_CANONICAL_DETAIL_KEY)
            != _CAP_CODE_CANONICAL_VERSION
        ):
            return None
        counters: dict[str, int] = {}
        for name in ("event_count", "discovered", "retained", "dropped"):
            value = cls._bounded_nonnegative_int(details.get(name))
            if value is None:
                return None
            counters[name] = value
        affected = cls._bounded_nonnegative_int(issue.affected_count)
        if (
            affected is None
            or affected != counters["dropped"]
            or counters["event_count"] == 0
            or counters["retained"] + counters["dropped"]
            > counters["discovered"]
        ):
            return None
        truncation_keys = optional.intersection(details)
        if truncation_keys:
            lower_bound = cls._bounded_nonnegative_int(
                details.get("truncated_candidates_lower_bound")
            )
            unknown = cls._bounded_nonnegative_int(
                details.get("truncated_candidates_unknown")
            )
            if (
                issue.retryable
                or truncation_keys != optional
                or details.get("truncated") is not True
                or lower_bound != counters["dropped"]
                or not unknown
            ):
                return None
            counters["truncated_candidates_unknown"] = unknown
        return counters

    @classmethod
    def _merge_completeness_issue_values(
        cls,
        existing: CompletenessIssue,
        issue: CompletenessIssue,
        *,
        accumulate: bool,
        bounded_collector_fan_in: bool = False,
    ) -> None:
        if bounded_collector_fan_in:
            existing_statuses = cls._collector_terminal_fan_in_statuses(existing)
            candidate_statuses = cls._collector_terminal_fan_in_statuses(issue)
            if existing_statuses is not None and candidate_statuses is not None:
                affected = (
                    min(
                        _MAX_COLLECTOR_COUNTER,
                        existing.affected_count + issue.affected_count,
                    )
                    if accumulate
                    else max(existing.affected_count, issue.affected_count)
                )
                existing.affected_count = affected
                existing.details["failure_count"] = affected
                existing.details["status_codes"] = sorted(
                    {*existing_statuses, *candidate_statuses}
                )[:_MAX_COLLECTOR_TELEMETRY_RECORDS]
                return

            existing_cap = cls._collector_cap_fan_in_metrics(existing)
            candidate_cap = cls._collector_cap_fan_in_metrics(issue)
            if existing_cap is not None and candidate_cap is not None:
                def combine(name: str) -> int:
                    if accumulate:
                        return min(
                            _MAX_COLLECTOR_COUNTER,
                            existing_cap[name] + candidate_cap[name],
                        )
                    return max(existing_cap[name], candidate_cap[name])

                event_count = combine("event_count")
                dropped = combine("dropped")
                retained = min(
                    combine("retained"),
                    _MAX_COLLECTOR_COUNTER - dropped,
                )
                discovered = max(retained + dropped, combine("discovered"))
                existing.retryable = existing.retryable or issue.retryable
                existing.affected_count = dropped
                existing.details.update({
                    "event_count": event_count,
                    "discovered": discovered,
                    "retained": retained,
                    "dropped": dropped,
                })
                if (
                    "truncated_candidates_unknown" in existing_cap
                    or "truncated_candidates_unknown" in candidate_cap
                ):
                    existing_unknown = existing_cap.get(
                        "truncated_candidates_unknown",
                        0,
                    )
                    candidate_unknown = candidate_cap.get(
                        "truncated_candidates_unknown",
                        0,
                    )
                    unknown = (
                        min(
                            _MAX_COLLECTOR_COUNTER,
                            existing_unknown + candidate_unknown,
                        )
                        if accumulate
                        else max(existing_unknown, candidate_unknown)
                    )
                    existing.details.update({
                        "truncated": True,
                        "truncated_candidates_lower_bound": dropped,
                        "truncated_candidates_unknown": max(1, unknown),
                    })
                return

        existing.retryable = existing.retryable or issue.retryable
        existing.affected_count = (
            existing.affected_count + issue.affected_count
            if accumulate
            else max(existing.affected_count, issue.affected_count)
        )
        for detail_key in (
            "event_count",
            "failure_count",
            "discovered",
            "retained",
            "dropped",
            "truncated_candidates",
            "truncated_candidates_lower_bound",
            "truncated_candidates_unknown",
        ):
            value = issue.details.get(detail_key)
            if isinstance(value, int) and not isinstance(value, bool):
                previous = existing.details.get(detail_key, 0)
                if isinstance(previous, int) and not isinstance(previous, bool):
                    existing.details[detail_key] = (
                        max(0, previous) + max(0, value)
                        if accumulate
                        else max(max(0, previous), max(0, value))
                    )
        statuses = {
            int(status)
            for status in (
                list(existing.details.get("status_codes", []))
                + list(issue.details.get("status_codes", []))
            )
            if isinstance(status, int) and not isinstance(status, bool)
        }
        if statuses:
            existing.details["status_codes"] = sorted(statuses)
        for boolean_key in ("partial", "resumable_frontier", "truncated"):
            if issue.details.get(boolean_key):
                existing.details[boolean_key] = True

    def _discard_restored_retryable_issues(self, stage: str) -> None:
        """Drop only retryable issues rehydrated from a prior attempt for one stage."""
        retained: list[CompletenessIssue] = []
        for issue in self._completeness_issues:
            issue_id = id(issue)
            if (
                issue_id in self._restored_retryable_issue_ids
                and issue.retryable
                and issue.stage == stage
            ):
                self._restored_retryable_issue_ids.discard(issue_id)
                self._restored_issue_ids.discard(issue_id)
                continue
            retained.append(issue)
        self._completeness_issues = retained

    def _resolve_restored_retryable_stage(self, stage: str) -> None:
        """Mark an actually re-executed stage recovered and remove only its historical failures."""
        self._discard_restored_retryable_issues(stage)
        self._resolved_retryable_stages.add(stage)

    def _merge_collector_issue(
        self,
        *,
        code: str,
        message: str,
        retryable: bool = False,
        affected_count: int,
        details: dict[str, Any],
    ) -> None:
        """Aggregate bounded collector telemetry across seeds without exposing request URLs."""
        bounded_code = self._canonical_collector_identifier(
            code,
            default="collector_telemetry",
            max_length=_MAX_COLLECTOR_CODE_LENGTH,
            raw_limit=_MAX_COLLECTOR_RAW_CODE_CHARS,
        ) or "collector_telemetry_invalid"
        bounded_details = dict(details)
        phase = bounded_details.get("phase")
        if isinstance(phase, str):
            bounded_details["phase"] = (
                self._canonical_collector_identifier(
                    phase,
                    default="unknown",
                    max_length=_MAX_COLLECTOR_PHASE_LENGTH,
                    raw_limit=_MAX_COLLECTOR_RAW_PHASE_CHARS,
                )
                or "unknown"
            )
        self._add_completeness_issue(
            code=bounded_code,
            stage=PipelineStage.CRAWL.value,
            message=message,
            retryable=retryable,
            affected_count=affected_count,
            details=bounded_details,
            bounded_collector_fan_in=True,
        )

    def _replace_collector_issue(
        self,
        *,
        code: str,
        message: str,
        affected_count: int,
        details: dict[str, Any],
        code_is_canonical: bool = False,
    ) -> None:
        """Replace one permanent cap issue with its checkpoint-ledger union totals."""
        bounded_code = (
            code
            if code_is_canonical and self._valid_canonical_cap_code(code)
            else self._canonical_cap_code(code)
        ) or "collector_cap_invalid"
        bounded_details = dict(details)
        bounded_details[_CAP_CODE_CANONICAL_DETAIL_KEY] = (
            _CAP_CODE_CANONICAL_VERSION
        )
        phase = bounded_details.get("phase")
        if isinstance(phase, str):
            bounded_details["phase"] = (
                self._canonical_collector_identifier(
                    phase,
                    default="unknown",
                    max_length=_MAX_COLLECTOR_PHASE_LENGTH,
                    raw_limit=_MAX_COLLECTOR_RAW_PHASE_CHARS,
                )
                or "unknown"
            )
        candidate = CompletenessIssue(
            code=bounded_code,
            stage=PipelineStage.CRAWL.value,
            message=message,
            retryable=False,
            affected_count=max(0, affected_count),
            details=bounded_details,
        )
        key = self._completeness_issue_key(candidate)
        existing = next(
            (
                issue
                for issue in self._completeness_issues
                if self._completeness_issue_key(issue) == key
            ),
            None,
        )
        if existing is None:
            self._completeness_issues.append(candidate)
            return
        existing.retryable = False
        if (
            existing.details.get("truncated")
            and candidate.details.get("truncated")
        ):
            selected = self._select_cap_loss_metrics(
                self._cap_loss_metrics_from_issue(existing),
                self._cap_loss_metrics_from_issue(candidate),
            )
            unknown = max(
                self._bounded_nonnegative_int(
                    existing.details.get("truncated_candidates_unknown")
                )
                or 0,
                self._bounded_nonnegative_int(
                    candidate.details.get("truncated_candidates_unknown")
                )
                or 0,
                1,
            )
            phase = str(
                candidate.details.get("phase")
                or existing.details.get("phase")
                or "unknown"
            )
            existing.affected_count, existing.details = (
                self._bounded_cap_loss_details(
                    phase=phase,
                    metrics=selected,
                    unknown=unknown,
                )
            )
            return
        existing.affected_count = candidate.affected_count
        existing.details = dict(candidate.details)

    def _note_runtime_observation_state(self, state: RuntimeObservationState) -> None:
        """Merge per-headless-phase observation state; any incomplete phase dominates."""
        if self._runtime_observation_state == "partial" or state == "partial":
            self._runtime_observation_state = "partial"
        elif state == "collected":
            self._runtime_observation_state = "collected"

    def _mark_runtime_observation_truncated(self, affected_count: int = 1) -> None:
        """Persist one URL-free completeness issue for any runtime evidence loss."""
        self._runtime_observation_truncated = True
        self._note_runtime_observation_state("partial")
        bounded_affected = min(
            _MAX_COLLECTOR_COUNTER,
            max(1, affected_count),
        )
        existing = next(
            (
                issue
                for issue in self._completeness_issues
                if issue.code == HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE
                and issue.stage == PipelineStage.CRAWL.value
                and issue.message == HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE
                and issue.retryable is False
                and set(issue.details) == {
                    "request_limit",
                    "websocket_limit",
                    "truncated",
                }
                and issue.details.get("request_limit")
                == _MAX_CHECKPOINT_RUNTIME_REQUESTS
                and issue.details.get("websocket_limit")
                == _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
                and issue.details.get("truncated") is True
                and issue.affected_count > 0
            ),
            None,
        )
        if existing is not None:
            existing.affected_count = max(
                existing.affected_count,
                bounded_affected,
            )
            existing.details["truncated"] = True
            return
        self._add_completeness_issue(
            code=HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
            stage=PipelineStage.CRAWL.value,
            message=HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE,
            retryable=False,
            affected_count=bounded_affected,
            details={
                "request_limit": _MAX_CHECKPOINT_RUNTIME_REQUESTS,
                "websocket_limit": _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS,
                "truncated": True,
            },
        )

    def _mark_runtime_observation_invalid(self) -> None:
        """Persist one URL-free schema/integrity loss distinct from cardinality overflow."""
        self._runtime_observation_invalid = True
        self._note_runtime_observation_state("partial")
        if any(
            issue.code == "collector_telemetry_invalid"
            and issue.stage == PipelineStage.CRAWL.value
            for issue in self._completeness_issues
        ):
            return
        self._add_completeness_issue(
            code="collector_telemetry_invalid",
            stage=PipelineStage.CRAWL.value,
            message="Collector runtime observation telemetry was malformed or unsupported",
            retryable=False,
            affected_count=1,
            details={"truncated": True},
        )

    @staticmethod
    def _valid_runtime_url(value: Any, *, websocket: bool) -> str | None:
        return canonical_runtime_url_identity(
            value,
            websocket=websocket,
            max_length=_MAX_CHECKPOINT_RUNTIME_URL_LENGTH,
        )

    @staticmethod
    def _valid_runtime_method(value: Any) -> str | None:
        if not isinstance(value, str) or not is_ijson_string(
            value, max_length=_MAX_CHECKPOINT_HTTP_METHOD_LENGTH
        ):
            return None
        method = value.strip().upper()
        if (
            not method
            or len(method) > _MAX_CHECKPOINT_HTTP_METHOD_LENGTH
            or any(char not in _HTTP_METHOD_TOKEN_CHARS for char in method)
        ):
            return None
        return method

    def _decode_runtime_checkpoint_payload(
        self,
        payload: Any,
    ) -> _DecodedRuntimeEvidence:
        """Decode untrusted v2 evidence with bounded work and explicit v1 migration."""
        if payload is None:
            return _DecodedRuntimeEvidence({}, {})
        if not isinstance(payload, dict):
            return _DecodedRuntimeEvidence({}, {}, invalid=True)
        version = payload.get("version")
        legacy_v1 = isinstance(version, int) and not isinstance(version, bool) and version == 1
        if not legacy_v1 and version != _RUNTIME_CHECKPOINT_VERSION:
            return _DecodedRuntimeEvidence({}, {}, invalid=True)

        invalid = legacy_v1
        raw_invalid = payload.get("invalid", False)
        if not legacy_v1:
            if not isinstance(raw_invalid, bool):
                invalid = True
            else:
                invalid |= raw_invalid
        raw_truncated = payload.get("truncated", False)
        if not isinstance(raw_truncated, bool):
            invalid = True
            overflow = False
        else:
            overflow = raw_truncated
        request_evidence: dict[tuple[str, str], frozenset[str]] = {}
        websocket_evidence: dict[str, frozenset[str]] = {}

        def _bounded_records(raw: Any, limit: int) -> tuple[list[Any], bool, bool]:
            if isinstance(raw, (set, frozenset)):
                try:
                    if len(raw) > limit:
                        return [], False, True
                except Exception:
                    return [], True, False
            elif not isinstance(raw, (list, tuple)):
                return [], raw is not None, False
            malformed_length = False
            declared_overflow = False
            try:
                declared_overflow = len(raw) > limit
            except Exception:
                malformed_length = True
            records: list[Any] = []
            try:
                records.extend(islice(raw, limit + 1))
            except Exception:
                return records, True, declared_overflow
            too_many = len(records) > limit
            if too_many:
                records = records[: limit + 1]
            return records, malformed_length, declared_overflow or too_many

        def _request_record(raw: Any) -> tuple[tuple[str, str] | None, Any]:
            if type(raw) is dict:
                raw_method, raw_url = raw.get("method"), raw.get("url")
                raw_facts = raw.get("evidence")
            elif type(raw) in (list, tuple):
                if len(raw) != 2:
                    return None, None
                raw_method, raw_url = raw[0], raw[1]
                raw_facts = None
            else:
                return None, None
            method = self._valid_runtime_method(raw_method)
            request_url = self._valid_runtime_url(raw_url, websocket=False)
            if method is None or request_url is None:
                return None, raw_facts
            return (method, request_url), raw_facts

        def _join_request(identity: tuple[str, str], facts: Iterable[str]) -> None:
            request_evidence[identity] = join_evidence_facts(
                request_evidence.get(identity),
                facts,
                allowed=HTTP_REQUEST_EVIDENCE,
            )

        raw_evidence = payload.get("request_evidence") if not legacy_v1 else None
        if raw_evidence is not None:
            records, malformed, exceeded = _bounded_records(
                raw_evidence, _MAX_CHECKPOINT_RUNTIME_REQUESTS
            )
            invalid |= malformed
            overflow |= exceeded
            for raw in records:
                identity, raw_facts = _request_record(raw)
                facts = normalize_evidence_facts(
                    raw_facts, allowed=HTTP_REQUEST_EVIDENCE
                )
                if identity is None or facts is None:
                    invalid = True
                    continue
                _join_request(identity, facts)

        records, malformed, exceeded = _bounded_records(
            payload.get("observed_requests", []),
            _MAX_CHECKPOINT_RUNTIME_REQUESTS,
        )
        invalid |= malformed
        overflow |= exceeded
        for raw in records:
            identity, raw_facts = _request_record(raw)
            if identity is None:
                invalid = True
                continue
            if (
                not legacy_v1
                and raw_facts is None
                and request_evidence.get(identity, frozenset())
                & HTTP_RESPONSE_EVIDENCE
            ):
                continue
            response_facts = None if legacy_v1 else normalize_evidence_facts(
                raw_facts, allowed=HTTP_RESPONSE_EVIDENCE
            )
            if response_facts is None:
                response_facts = frozenset({"response_unknown"})
                invalid = True
            _join_request(identity, response_facts)
        if not legacy_v1:
            records, malformed, exceeded = _bounded_records(
                payload.get("dispatched_requests", []),
                _MAX_CHECKPOINT_RUNTIME_REQUESTS,
            )
            invalid |= malformed
            overflow |= exceeded
            for raw in records:
                identity, _ = _request_record(raw)
                if identity is None:
                    invalid = True
                    continue
                _join_request(identity, ("request_dispatched",))

            records, malformed, exceeded = _bounded_records(
                payload.get("blocked_requests", []),
                _MAX_CHECKPOINT_RUNTIME_REQUESTS,
            )
            invalid |= malformed
            overflow |= exceeded
            for raw in records:
                identity, _ = _request_record(raw)
                if identity is None:
                    invalid = True
                    continue
                _join_request(identity, ("state_change_blocked",))

        raw_ws_evidence = payload.get("websocket_evidence") if not legacy_v1 else None
        if raw_ws_evidence is not None:
            records, malformed, exceeded = _bounded_records(
                raw_ws_evidence, _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
            )
            invalid |= malformed
            overflow |= exceeded
            for raw in records:
                if type(raw) is not dict:
                    invalid = True
                    continue
                websocket_url = self._valid_runtime_url(raw.get("url"), websocket=True)
                facts = normalize_evidence_facts(
                    raw.get("evidence"), allowed=WEBSOCKET_EVIDENCE
                )
                if websocket_url is None or facts is None:
                    invalid = True
                    continue
                websocket_evidence[websocket_url] = join_evidence_facts(
                    websocket_evidence.get(websocket_url),
                    facts,
                    allowed=WEBSOCKET_EVIDENCE,
                )

        records, malformed, exceeded = _bounded_records(
            payload.get("observed_websockets", []),
            _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS,
        )
        invalid |= malformed
        overflow |= exceeded
        for raw_url in records:
            websocket_url = self._valid_runtime_url(raw_url, websocket=True)
            if websocket_url is None:
                invalid = True
                continue
            websocket_facts = (
                ("request_sent",)
                if legacy_v1
                else ("request_sent", "handshake_confirmed")
            )
            websocket_evidence[websocket_url] = join_evidence_facts(
                websocket_evidence.get(websocket_url),
                websocket_facts,
                allowed=WEBSOCKET_EVIDENCE,
            )
        if not legacy_v1:
            records, malformed, exceeded = _bounded_records(
                payload.get("dispatched_websockets", []),
                _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS,
            )
            invalid |= malformed
            overflow |= exceeded
            for raw_url in records:
                websocket_url = self._valid_runtime_url(raw_url, websocket=True)
                if websocket_url is None:
                    invalid = True
                    continue
                websocket_evidence[websocket_url] = join_evidence_facts(
                    websocket_evidence.get(websocket_url),
                    ("request_sent",),
                    allowed=WEBSOCKET_EVIDENCE,
                )

        counts: dict[str, int] = {}
        for field in (
            "blocked_state_change_count",
            "state_change_attempt_count",
            "state_change_attempts_dropped",
        ):
            raw_count = payload.get(field, 0)
            bounded = self._bounded_nonnegative_int(raw_count)
            if bounded is None or bounded > MAX_IJSON_INTEGER:
                invalid = True
                bounded = 0
            counts[field] = bounded
        if counts["state_change_attempts_dropped"]:
            invalid = True
        if len(request_evidence) > _MAX_CHECKPOINT_RUNTIME_REQUESTS:
            overflow = True
            retained = set(
                sorted(request_evidence, key=runtime_evidence_order_key)[
                    :_MAX_CHECKPOINT_RUNTIME_REQUESTS
                ]
            )
            request_evidence = {
                identity: facts
                for identity, facts in request_evidence.items()
                if identity in retained
            }
        if len(websocket_evidence) > _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS:
            overflow = True
            retained_ws = set(
                sorted(websocket_evidence, key=runtime_evidence_order_key)[
                    :_MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
                ]
            )
            websocket_evidence = {
                identity: facts
                for identity, facts in websocket_evidence.items()
                if identity in retained_ws
            }
        return _DecodedRuntimeEvidence(
            request_evidence=request_evidence,
            websocket_evidence=websocket_evidence,
            blocked_state_change_count=counts["blocked_state_change_count"],
            state_change_attempt_count=counts["state_change_attempt_count"],
            state_change_attempts_dropped=counts["state_change_attempts_dropped"],
            invalid=invalid,
            overflow=overflow,
            legacy_v1=legacy_v1,
        )

    def _merge_runtime_checkpoint_evidence(self, state: Any) -> dict[str, Any] | None:
        """Merge collector/checkpoint runtime evidence without changing a provisional state."""
        if not isinstance(state, dict):
            return None
        payload = state.get(_RUNTIME_CHECKPOINT_KEY)
        if payload is None:
            return None
        decoded = self._decode_runtime_checkpoint_payload(payload)
        for identity, facts in decoded.request_evidence.items():
            self._request_evidence[identity] = join_evidence_facts(
                self._request_evidence.get(identity),
                facts,
                allowed=HTTP_REQUEST_EVIDENCE,
            )
        for websocket_url, facts in decoded.websocket_evidence.items():
            self._websocket_evidence[websocket_url] = join_evidence_facts(
                self._websocket_evidence.get(websocket_url),
                facts,
                allowed=WEBSOCKET_EVIDENCE,
            )

        dropped = 0
        request_keys = set(self._request_evidence)
        if len(request_keys) > _MAX_CHECKPOINT_RUNTIME_REQUESTS:
            retained = set(
                sorted(request_keys, key=runtime_evidence_order_key)[
                    :_MAX_CHECKPOINT_RUNTIME_REQUESTS
                ]
            )
            dropped += len(request_keys) - len(retained)
            self._request_evidence = {
                identity: facts
                for identity, facts in self._request_evidence.items()
                if identity in retained
            }
        websocket_keys = set(self._websocket_evidence)
        if len(websocket_keys) > _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS:
            retained_ws = set(
                sorted(websocket_keys, key=runtime_evidence_order_key)[
                    :_MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
                ]
            )
            dropped += len(websocket_keys) - len(retained_ws)
            self._websocket_evidence = {
                identity: facts
                for identity, facts in self._websocket_evidence.items()
                if identity in retained_ws
            }
        self._observed_requests = {
            identity
            for identity, facts in self._request_evidence.items()
            if facts & HTTP_RESPONSE_EVIDENCE
        }
        self._dispatched_requests = decoded.dispatched_requests | {
            identity
            for identity, facts in self._request_evidence.items()
            if "request_dispatched" in facts
        }
        self._inconclusive_requests = {
            identity
            for identity, facts in self._request_evidence.items()
            if facts & {"request_blocked", "state_change_blocked"}
            or (
                "request_dispatched" in facts
                and not facts & HTTP_RESPONSE_EVIDENCE
            )
        }
        self._observed_websockets = {
            identity
            for identity, facts in self._websocket_evidence.items()
            if "handshake_confirmed" in facts
        }
        self._dispatched_websockets = {
            identity
            for identity, facts in self._websocket_evidence.items()
            if "request_sent" in facts
        }
        self._blocked_state_change_count = max(
            self._blocked_state_change_count,
            decoded.blocked_state_change_count,
        )
        self._state_change_attempt_count = max(
            self._state_change_attempt_count,
            decoded.state_change_attempt_count,
        )
        self._state_change_attempts_dropped = max(
            self._state_change_attempts_dropped,
            decoded.state_change_attempts_dropped,
        )
        if dropped or decoded.overflow:
            self._mark_runtime_observation_truncated(max(1, dropped))
        if decoded.invalid:
            self._mark_runtime_observation_invalid()
        return payload if isinstance(payload, dict) else None

    def _restore_runtime_checkpoint_state(self, state: Any) -> None:
        """Restore checkpointed runtime evidence and its final collection tri-state."""
        payload = self._merge_runtime_checkpoint_evidence(state)
        if payload is None:
            return
        restored_state = payload.get("state")
        if restored_state in {"not_collected", "partial", "collected"}:
            if restored_state != "not_collected":
                self._note_runtime_observation_state(restored_state)
            elif self._observed_requests or self._observed_websockets:
                # Legacy/in-flight checkpoints may have evidence but no terminal phase marker.
                self._note_runtime_observation_state("partial")
        else:
            self._note_runtime_observation_state("partial")

    def _build_runtime_checkpoint_state(self) -> dict[str, Any]:
        """Serialize deterministic, bounded runtime evidence into the sealed checkpoint."""
        for identity in self._observed_requests:
            self._request_evidence[identity] = join_evidence_facts(
                self._request_evidence.get(identity),
                ("response_unknown",),
                allowed=HTTP_REQUEST_EVIDENCE,
            )
        for identity in self._dispatched_requests:
            self._request_evidence[identity] = join_evidence_facts(
                self._request_evidence.get(identity),
                ("request_dispatched",),
                allowed=HTTP_REQUEST_EVIDENCE,
            )
        for websocket_url in self._observed_websockets:
            self._websocket_evidence[websocket_url] = join_evidence_facts(
                self._websocket_evidence.get(websocket_url),
                ("request_sent", "handshake_confirmed"),
                allowed=WEBSOCKET_EVIDENCE,
            )
        dropped = 0
        request_keys = sorted(self._request_evidence, key=runtime_evidence_order_key)
        if len(request_keys) > _MAX_CHECKPOINT_RUNTIME_REQUESTS:
            dropped += len(request_keys) - _MAX_CHECKPOINT_RUNTIME_REQUESTS
            keep = set(request_keys[:_MAX_CHECKPOINT_RUNTIME_REQUESTS])
            self._request_evidence = {
                identity: facts
                for identity, facts in self._request_evidence.items()
                if identity in keep
            }
        websocket_keys = sorted(self._websocket_evidence, key=runtime_evidence_order_key)
        if len(websocket_keys) > _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS:
            dropped += len(websocket_keys) - _MAX_CHECKPOINT_RUNTIME_WEBSOCKETS
            keep_ws = set(websocket_keys[:_MAX_CHECKPOINT_RUNTIME_WEBSOCKETS])
            self._websocket_evidence = {
                identity: facts
                for identity, facts in self._websocket_evidence.items()
                if identity in keep_ws
            }
        if dropped:
            self._mark_runtime_observation_truncated(dropped)
        self._observed_requests = {
            identity
            for identity, facts in self._request_evidence.items()
            if facts & HTTP_RESPONSE_EVIDENCE
        }
        self._dispatched_requests = {
            identity
            for identity, facts in self._request_evidence.items()
            if "request_dispatched" in facts
        }
        self._inconclusive_requests = {
            identity
            for identity, facts in self._request_evidence.items()
            if facts & {"request_blocked", "state_change_blocked"}
            or (
                "request_dispatched" in facts
                and not facts & HTTP_RESPONSE_EVIDENCE
            )
        }
        self._observed_websockets = {
            identity
            for identity, facts in self._websocket_evidence.items()
            if "handshake_confirmed" in facts
        }
        self._dispatched_websockets = {
            identity
            for identity, facts in self._websocket_evidence.items()
            if "request_sent" in facts
        }
        requests = sorted(self._observed_requests, key=runtime_evidence_order_key)
        websockets = sorted(self._observed_websockets, key=runtime_evidence_order_key)
        truncated = self._runtime_observation_truncated
        serialized_state: RuntimeObservationState = (
            "partial" if truncated else self._runtime_observation_state
        )
        return {
            "version": _RUNTIME_CHECKPOINT_VERSION,
            "state": serialized_state,
            "observed_requests": [
                {
                    "method": method,
                    "url": request_url,
                    "evidence": sorted(
                        self._request_evidence[(method, request_url)]
                        & HTTP_RESPONSE_EVIDENCE
                    ),
                }
                for method, request_url in requests[:_MAX_CHECKPOINT_RUNTIME_REQUESTS]
                if self._valid_runtime_method(method) is not None
                and self._valid_runtime_url(request_url, websocket=False) is not None
            ],
            "request_evidence": [
                {
                    "method": method,
                    "url": request_url,
                    "evidence": sorted(facts),
                }
                for (method, request_url), facts in sorted(
                    self._request_evidence.items(),
                    key=lambda item: runtime_evidence_order_key(item[0]),
                )
            ],
            "dispatched_requests": [
                {"method": method, "url": request_url}
                for method, request_url in sorted(
                    self._dispatched_requests,
                    key=runtime_evidence_order_key,
                )
            ],
            "observed_websockets": [
                websocket_url
                for websocket_url in websockets[:_MAX_CHECKPOINT_RUNTIME_WEBSOCKETS]
                if self._valid_runtime_url(websocket_url, websocket=True) is not None
            ],
            "dispatched_websockets": sorted(
                self._dispatched_websockets,
                key=runtime_evidence_order_key,
            ),
            "websocket_evidence": [
                {"url": websocket_url, "evidence": sorted(facts)}
                for websocket_url, facts in sorted(
                    self._websocket_evidence.items(),
                    key=lambda item: runtime_evidence_order_key(item[0]),
                )
            ],
            "blocked_state_change_count": self._blocked_state_change_count,
            "state_change_attempt_count": self._state_change_attempt_count,
            "state_change_attempts_dropped": self._state_change_attempts_dropped,
            "invalid": self._runtime_observation_invalid,
            "truncated": truncated,
        }

    @staticmethod
    def _bounded_nonnegative_int(value: Any) -> int | None:
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
            or value > _MAX_COLLECTOR_COUNTER
        ):
            return None
        return value

    @staticmethod
    def _canonical_collector_identifier(
        value: Any,
        *,
        default: str,
        max_length: int,
        raw_limit: int,
    ) -> str | None:
        """Return a bounded stable label without silently prefix-truncating identity."""
        if (
            not isinstance(value, str)
            or not value
            or len(value) > raw_limit
        ):
            return None
        if len(value) <= max_length and all(
            char in _COLLECTOR_IDENTIFIER_CHARS for char in value
        ):
            return value

        encoded = value.encode("utf-8", "surrogatepass")
        digest = hashlib.sha256(b"bundleInspector:collector-identifier:v1\0")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        suffix = digest.hexdigest()[:24]
        prefix_limit = max(1, max_length - len(suffix) - 1)
        prefix = "".join(
            char if char in _COLLECTOR_IDENTIFIER_CHARS else "_"
            for char in value[:prefix_limit]
        ).strip("_.:-")
        if not prefix:
            prefix = default[:prefix_limit]
        return f"{prefix[:prefix_limit]}_{suffix}"

    @staticmethod
    def _canonical_cap_code(value: Any) -> str | None:
        """Keep built-in cap codes readable and map extension codes to opaque full digests."""
        if (
            not isinstance(value, str)
            or not value
            or len(value) > _MAX_COLLECTOR_RAW_CODE_CHARS
        ):
            return None
        if value in _BUILTIN_COLLECTOR_CAP_CODES:
            return value
        encoded = value.encode("utf-8", "surrogatepass")
        digest = hashlib.sha256(_CAP_CODE_FINGERPRINT_DOMAIN)
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
        return f"{_EXTERNAL_CAP_CODE_PREFIX}{digest.hexdigest()}"

    @staticmethod
    def _canonical_collector_terminal_code(value: Any) -> str | None:
        """Preserve built-in causes and collapse extension identities before persistence."""
        return canonical_collector_terminal_code(value)

    @staticmethod
    def _valid_canonical_cap_code(value: Any) -> bool:
        if not isinstance(value, str):
            return False
        if value in _BUILTIN_COLLECTOR_CAP_CODES:
            return True
        if not value.startswith(_EXTERNAL_CAP_CODE_PREFIX):
            return False
        digest = value[len(_EXTERNAL_CAP_CODE_PREFIX):]
        return (
            len(digest) == 64
            and all(char in "0123456789abcdef" for char in digest)
        )

    @classmethod
    def _is_markerless_legacy_collector_cap(
        cls,
        issue: CompletenessIssue,
        details: dict[str, Any],
    ) -> bool:
        """Recognize only exact pre-marker shapes emitted by built-in crawl collectors."""
        if issue.retryable or issue.stage != PipelineStage.CRAWL.value:
            return False
        phase = details.get("phase")
        if (
            not isinstance(phase, str)
            or phase not in _LEGACY_COLLECTOR_CAP_PHASES.get(issue.code, ())
        ):
            return False
        event_count = cls._bounded_nonnegative_int(details.get("event_count"))
        counters = cls._cap_loss_counters(details)
        return bool(
            event_count
            and counters is not None
            and issue.affected_count > 0
            and counters["dropped"] == issue.affected_count
            and counters["retained"] + counters["dropped"]
            == counters["discovered"]
        )

    @staticmethod
    def _select_cap_loss_counters(
        first: dict[str, int],
        second: dict[str, int],
    ) -> dict[str, int]:
        """Select one complete observation, prioritizing the strongest loss lower bound."""
        selected = max(
            (first, second),
            key=lambda item: (
                item.get("dropped", 0),
                item.get("discovered", 0),
                item.get("retained", 0),
            ),
        )
        return {
            name: max(0, selected.get(name, 0))
            for name in ("discovered", "retained", "dropped")
        }

    @staticmethod
    def _select_cap_loss_metrics(
        first: dict[str, int],
        second: dict[str, int],
    ) -> dict[str, int]:
        """Select one coherent aggregate rather than synthesizing fieldwise maxima."""
        selected = max(
            (first, second),
            key=lambda item: (
                item.get("dropped", 0),
                item.get("discovered", 0),
                item.get("retained", 0),
                item.get("event_count", 0),
            ),
        )
        return {
            name: max(0, selected.get(name, 0))
            for name in ("event_count", "discovered", "retained", "dropped")
        }

    @classmethod
    def _cap_loss_metrics_from_issue(
        cls,
        issue: CompletenessIssue,
    ) -> dict[str, int]:
        metrics: dict[str, int] = {}
        for name in ("event_count", "discovered", "retained", "dropped"):
            metrics[name] = cls._bounded_nonnegative_int(
                issue.details.get(name)
            ) or 0
        affected = cls._bounded_nonnegative_int(issue.affected_count) or 0
        metrics["event_count"] = max(
            metrics["event_count"],
            1 if affected > 0 else 0,
        )
        metrics["dropped"] = max(metrics["dropped"], affected)
        metrics["discovered"] = max(
            metrics["discovered"],
            metrics["retained"] + metrics["dropped"],
        )
        return metrics

    @staticmethod
    def _collector_telemetry_fingerprint(
        kind: str,
        *values: str,
    ) -> str:
        digest = hashlib.sha256(b"bundleInspector:collector-telemetry:v1\0")
        for value in (kind, *values):
            encoded = value.encode("utf-8", "surrogatepass")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
        return digest.hexdigest()

    def _normalize_collector_record(
        self,
        name: str,
        raw: Any,
        *,
        phase_name: str,
    ) -> dict[str, Any] | None:
        """Validate one extension-facing collector record before copying or grouping it."""
        if not isinstance(raw, dict):
            return None
        raw_phase = raw.get("phase", phase_name)
        phase = self._canonical_collector_identifier(
            raw_phase,
            default=phase_name or "unknown",
            max_length=_MAX_COLLECTOR_PHASE_LENGTH,
            raw_limit=_MAX_COLLECTOR_RAW_PHASE_CHARS,
        )
        if phase is None:
            return None
        status = raw.get("status")
        bounded_status = None
        if status is not None:
            bounded_status = self._bounded_nonnegative_int(status)
            if bounded_status is None:
                return None
        raw_url = raw.get("url", "")
        raw_reason = raw.get("reason", "")
        raw_authority = raw.get("authority", "observed")
        if (
            not isinstance(raw_url, str)
            or len(raw_url) > _MAX_COLLECTOR_IDENTITY_CHARS
            or not isinstance(raw_reason, str)
            or len(raw_reason) > _MAX_COLLECTOR_RAW_CODE_CHARS
            or not isinstance(raw_authority, str)
            or raw_authority not in {"observed", "derived", "speculative"}
        ):
            return None
        authority_fields = (
            {"authority": raw_authority}
            if raw_authority != "observed"
            else {}
        )
        authority_fingerprint = (
            (raw_authority,)
            if raw_authority != "observed"
            else ()
        )
        if name == "retryable_failures":
            return {
                "phase": phase,
                "status": bounded_status,
                **authority_fields,
                "_fingerprint": self._collector_telemetry_fingerprint(
                    name,
                    raw_phase,
                    raw_url,
                    raw_reason,
                    str(bounded_status),
                    *authority_fingerprint,
                ),
            }

        raw_code = raw["code"] if "code" in raw else (
            "crawl_terminal_failure"
            if name == "terminal_failures"
            else "crawl_cap_reached"
        )
        if name == "terminal_failures":
            code = self._canonical_collector_terminal_code(raw_code)
            if code is None:
                return None
            return {
                "code": code,
                "phase": phase,
                "status": bounded_status,
                **authority_fields,
                "_fingerprint": self._collector_telemetry_fingerprint(
                    name,
                    raw_phase,
                    raw_url,
                    raw_reason,
                    str(bounded_status),
                    raw_code,
                    *authority_fingerprint,
                ),
            }
        if name != "cap_events":
            return None
        code = self._canonical_cap_code(raw_code)
        if code is None:
            return None
        if "resumable" not in raw or not isinstance(raw["resumable"], bool):
            return None

        raw_unit = raw.get("unit", "")
        if (
            not isinstance(raw_unit, str)
            or len(raw_unit) > _MAX_COLLECTOR_IDENTITY_CHARS
        ):
            return None
        counters = self._cap_loss_counters(raw)
        if counters is None or counters["dropped"] == 0:
            return None
        fingerprint = self._cap_loss_fingerprint(
            raw_code,
            phase_name,
            {
                "url": raw_url,
                "unit": raw_unit,
            },
        )
        return {
            "code": code,
            "phase": phase,
            **counters,
            "resumable": raw["resumable"],
            "_fingerprint": fingerprint,
        }

    @staticmethod
    def _collector_record_marker(
        name: str,
        record: dict[str, Any],
    ) -> tuple[Any, ...]:
        if name == "retryable_failures":
            return (
                record.get("phase"),
                record.get("status"),
                record.get("authority", "observed"),
                record.get("_fingerprint"),
            )
        if name == "terminal_failures":
            return (
                record.get("code"),
                record.get("phase"),
                record.get("status"),
                record.get("authority", "observed"),
                record.get("_fingerprint"),
            )
        return (
            record.get("code"),
            record.get("phase"),
            record.get("_fingerprint"),
        )

    def _bounded_collector_records(
        self,
        name: str,
        *,
        collector: Any,
        nested: Any,
        phase_name: str,
    ) -> tuple[list[dict[str, Any]], int]:
        """Read a bounded prefix without materializing an extension-provided iterable."""
        records: list[dict[str, Any]] = []
        record_indexes: dict[tuple[Any, ...], int] = {}
        examined = 0
        unknown = 0
        exhausted = False
        limit = max(0, _MAX_COLLECTOR_TELEMETRY_RECORDS)
        for source in (collector, nested):
            if source is None:
                continue
            try:
                raw_records = getattr(source, name, None)
                iterator = iter(()) if raw_records is None else iter(raw_records)
            except Exception:
                unknown = min(_MAX_COLLECTOR_COUNTER, unknown + 1)
                continue
            try:
                for raw in iterator:
                    if examined >= limit:
                        unknown = max(1, unknown)
                        exhausted = True
                        break
                    examined += 1
                    record = self._normalize_collector_record(
                        name,
                        raw,
                        phase_name=phase_name,
                    )
                    if record is None:
                        unknown = min(_MAX_COLLECTOR_COUNTER, unknown + 1)
                        continue
                    marker = self._collector_record_marker(name, record)
                    existing_index = record_indexes.get(marker)
                    if existing_index is not None:
                        if name == "cap_events":
                            existing = records[existing_index]
                            selected = self._select_cap_loss_counters(
                                {
                                    counter: int(existing[counter])
                                    for counter in ("discovered", "retained", "dropped")
                                },
                                {
                                    counter: int(record[counter])
                                    for counter in ("discovered", "retained", "dropped")
                                },
                            )
                            existing.update(selected)
                            existing["resumable"] = bool(
                                existing["resumable"] and record["resumable"]
                            )
                        continue
                    record_indexes[marker] = len(records)
                    records.append(record)
            except Exception:
                unknown = min(_MAX_COLLECTOR_COUNTER, unknown + 1)
            if exhausted:
                break
        return records, unknown

    @staticmethod
    def _cap_loss_fingerprint(
        code: str,
        phase: str,
        event: dict[str, Any],
    ) -> str:
        """Hash one permanent loss unit without persisting its raw URL or unit label."""
        digest = hashlib.sha256(_CAP_LOSS_FINGERPRINT_DOMAIN)
        for value in (
            code,
            phase,
            str(event.get("url", "")),
            str(event.get("unit", "")),
            "permanent_cap_loss",
        ):
            encoded = value.encode("utf-8", "surrogatepass")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
        return digest.hexdigest()

    @staticmethod
    def _valid_cap_loss_fingerprint(value: Any) -> bool:
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(char in "0123456789abcdef" for char in value)
        )

    def _cap_loss_ledger_entry_count(self) -> int:
        return sum(len(events) for events in self._permanent_cap_loss_ledger.values())

    def _cap_loss_ledger_group_count(self) -> int:
        return len(
            set(self._permanent_cap_loss_ledger)
            | set(self._permanent_cap_loss_floor)
            | set(self._permanent_cap_loss_unknown)
        )

    @classmethod
    def _cap_loss_counters(
        cls,
        event: dict[str, Any],
    ) -> dict[str, int] | None:
        counters: dict[str, int] = {}
        for name in ("discovered", "retained", "dropped"):
            value = cls._bounded_nonnegative_int(event.get(name))
            if value is None or value > _MAX_COLLECTOR_EVENT_COUNTER:
                return None
            counters[name] = value
        if counters["retained"] + counters["dropped"] > counters["discovered"]:
            return None
        return counters

    def _cap_loss_batch(
        self,
        *,
        code: str,
        phase: str,
        events: Iterable[dict[str, Any]],
    ) -> tuple[dict[str, dict[str, int]], int]:
        """Deduplicate one observed batch without retaining any raw loss-unit identity."""
        batch: dict[str, dict[str, int]] = {}
        unknown = 0
        for index, event in enumerate(events):
            if index >= _MAX_COLLECTOR_TELEMETRY_RECORDS:
                unknown = max(1, unknown)
                break
            raw_fingerprint = event.get("_fingerprint")
            if self._valid_cap_loss_fingerprint(raw_fingerprint):
                fingerprint = str(raw_fingerprint)
            else:
                fingerprint = self._cap_loss_fingerprint(code, phase, event)
            counters = self._cap_loss_counters(event)
            if counters is None:
                unknown = min(_MAX_COLLECTOR_COUNTER, unknown + 1)
                continue
            existing = batch.get(fingerprint)
            if existing is None:
                batch[fingerprint] = counters
                continue
            batch[fingerprint] = self._select_cap_loss_counters(
                existing,
                counters,
            )
        return batch, unknown

    @staticmethod
    def _cap_loss_metrics(events: dict[str, dict[str, int]]) -> dict[str, int]:
        return {
            "event_count": len(events),
            "discovered": sum(event["discovered"] for event in events.values()),
            "retained": sum(event["retained"] for event in events.values()),
            "dropped": sum(event["dropped"] for event in events.values()),
        }

    def _merge_cap_loss_floor(
        self,
        group: tuple[str, str],
        metrics: dict[str, int],
    ) -> None:
        """Retain a monotonic lower bound when exact cross-attempt identity is unavailable."""
        candidate = {
            name: max(0, metrics.get(name, 0))
            for name in ("event_count", "discovered", "retained", "dropped")
        }
        floor = self._permanent_cap_loss_floor.get(group)
        self._permanent_cap_loss_floor[group] = (
            candidate
            if floor is None
            else self._select_cap_loss_metrics(floor, candidate)
        )

    def _cap_loss_group_metrics(
        self,
        group: tuple[str, str],
    ) -> tuple[dict[str, int], int]:
        exact = self._cap_loss_metrics(
            self._permanent_cap_loss_ledger.get(group, {})
        )
        floor = self._permanent_cap_loss_floor.get(group, {})
        metrics = (
            exact
            if not floor
            else self._select_cap_loss_metrics(exact, floor)
        )
        unknown = max(0, self._permanent_cap_loss_unknown.get(group, 0))
        if floor:
            unknown = max(1, unknown)
        return metrics, unknown

    def _cap_loss_issue_details(
        self,
        group: tuple[str, str],
    ) -> tuple[int, dict[str, Any]]:
        metrics, unknown = self._cap_loss_group_metrics(group)
        details: dict[str, Any] = {
            "phase": group[1],
            **metrics,
            "resumable_frontier": False,
            "recovery_class": "permanent_loss",
            _CAP_CODE_CANONICAL_DETAIL_KEY: _CAP_CODE_CANONICAL_VERSION,
        }
        if unknown:
            details.update({
                "truncated": True,
                "truncated_candidates_lower_bound": metrics["dropped"],
                "truncated_candidates_unknown": unknown,
            })
        return metrics["dropped"], details

    @staticmethod
    def _bounded_cap_loss_details(
        *,
        phase: str,
        metrics: dict[str, int],
        unknown: int,
    ) -> tuple[int, dict[str, Any]]:
        bounded = {
            name: min(
                _MAX_COLLECTOR_COUNTER,
                max(0, metrics.get(name, 0)),
            )
            for name in ("event_count", "discovered", "retained", "dropped")
        }
        bounded["retained"] = min(
            bounded["retained"],
            _MAX_COLLECTOR_COUNTER - bounded["dropped"],
        )
        bounded["discovered"] = max(
            bounded["discovered"],
            bounded["retained"] + bounded["dropped"],
        )
        return bounded["dropped"], {
            "phase": phase,
            **bounded,
            "resumable_frontier": False,
            "recovery_class": "permanent_loss",
            _CAP_CODE_CANONICAL_DETAIL_KEY: _CAP_CODE_CANONICAL_VERSION,
            "truncated": True,
            "truncated_candidates_lower_bound": bounded["dropped"],
            "truncated_candidates_unknown": max(1, unknown),
        }

    def _restore_legacy_cap_loss_floor(self, issue: CompletenessIssue) -> None:
        """Mark ledger-less permanent cap counts as lower bounds, never exact unions."""
        recovery_class = issue.details.get("recovery_class")
        if recovery_class not in {"permanent_loss", "retryable_frontier"}:
            return
        phase = issue.details.get("phase")
        if not isinstance(phase, str):
            return
        original_code = issue.code
        raw_code_version = issue.details.get(_CAP_CODE_CANONICAL_DETAIL_KEY)
        code_is_canonical = (
            isinstance(raw_code_version, int)
            and not isinstance(raw_code_version, bool)
            and raw_code_version == _CAP_CODE_CANONICAL_VERSION
        )
        bounded_code = (
            original_code
            if code_is_canonical
            and self._valid_canonical_cap_code(original_code)
            else self._canonical_cap_code(original_code)
        )
        bounded_phase = self._canonical_collector_identifier(
            phase,
            default="unknown",
            max_length=_MAX_COLLECTOR_PHASE_LENGTH,
            raw_limit=_MAX_COLLECTOR_RAW_PHASE_CHARS,
        )
        if bounded_code is None or bounded_phase is None:
            issue.code = "collector_cap_invalid"
            if recovery_class == "retryable_frontier":
                issue.details["phase"] = bounded_phase or "unknown"
                issue.details[_CAP_CODE_CANONICAL_DETAIL_KEY] = (
                    _CAP_CODE_CANONICAL_VERSION
                )
                return
            issue.affected_count, issue.details = self._bounded_cap_loss_details(
                phase="unknown",
                metrics=self._cap_loss_metrics_from_issue(issue),
                unknown=1,
            )
            return
        issue.code = bounded_code
        issue.details["phase"] = bounded_phase
        issue.details[_CAP_CODE_CANONICAL_DETAIL_KEY] = (
            _CAP_CODE_CANONICAL_VERSION
        )
        if recovery_class != "permanent_loss" or issue.retryable:
            return
        group = (bounded_code, bounded_phase)
        legacy_group = (original_code[:160], phase[:80])
        if legacy_group != group and (
            legacy_group in self._permanent_cap_loss_ledger
            or legacy_group in self._permanent_cap_loss_floor
            or legacy_group in self._permanent_cap_loss_unknown
        ):
            # Older ledgers truncated long group codes before hashing. Raw loss-unit identity is
            # unavailable, so migrate only its aggregate lower bound and mark it unknown rather
            # than double-counting the next exact full-code observation.
            legacy_metrics, legacy_unknown = self._cap_loss_group_metrics(
                legacy_group
            )
            self._permanent_cap_loss_ledger.pop(legacy_group, None)
            self._permanent_cap_loss_floor.pop(legacy_group, None)
            self._permanent_cap_loss_unknown.pop(legacy_group, None)
            self._merge_cap_loss_floor(group, legacy_metrics)
            self._permanent_cap_loss_unknown[group] = max(
                self._permanent_cap_loss_unknown.get(group, 0),
                legacy_unknown,
                1,
            )
        if (
            group in self._permanent_cap_loss_ledger
            and group not in self._permanent_cap_loss_floor
            and group not in self._permanent_cap_loss_unknown
        ):
            return
        if (
            group not in self._permanent_cap_loss_floor
            and group not in self._permanent_cap_loss_ledger
        ):
            metrics = self._cap_loss_metrics_from_issue(issue)
            if self._cap_loss_ledger_group_count() >= _MAX_CAP_LOSS_LEDGER_GROUPS:
                raw_unknown = issue.details.get(
                    "truncated_candidates_unknown",
                    1,
                )
                unknown = (
                    max(1, raw_unknown)
                    if isinstance(raw_unknown, int)
                    and not isinstance(raw_unknown, bool)
                    else 1
                )
                bounded_count, bounded_details = self._bounded_cap_loss_details(
                    phase=bounded_phase,
                    metrics=metrics,
                    unknown=unknown,
                )
                issue.affected_count = bounded_count
                issue.details = bounded_details
                return
            self._merge_cap_loss_floor(group, metrics)
            self._permanent_cap_loss_unknown[group] = 1
        bounded_count, bounded_details = self._cap_loss_issue_details(group)
        issue.affected_count = bounded_count
        issue.details = bounded_details

    def _record_permanent_cap_events(
        self,
        *,
        code: str,
        phase: str,
        events: Iterable[dict[str, Any]],
        code_is_canonical: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        """Union permanent cap loss units across retries and return exact-or-bounded telemetry."""
        bounded_code = (
            code
            if code_is_canonical and self._valid_canonical_cap_code(code)
            else self._canonical_cap_code(code)
        )
        bounded_phase = self._canonical_collector_identifier(
            phase,
            default="unknown",
            max_length=_MAX_COLLECTOR_PHASE_LENGTH,
            raw_limit=_MAX_COLLECTOR_RAW_PHASE_CHARS,
        )
        if bounded_code is None or bounded_phase is None:
            return self._bounded_cap_loss_details(
                phase="unknown",
                metrics={
                    "event_count": 0,
                    "discovered": 0,
                    "retained": 0,
                    "dropped": 0,
                },
                unknown=1,
            )
        group = (bounded_code, bounded_phase)
        batch, batch_unknown = self._cap_loss_batch(
            code=code,
            phase=phase,
            events=events,
        )
        if not batch:
            return self._bounded_cap_loss_details(
                phase=bounded_phase,
                metrics=self._cap_loss_metrics(batch),
                unknown=max(1, batch_unknown),
            )
        group_events = self._permanent_cap_loss_ledger.get(group)
        if group_events is None:
            tracked_groups = (
                set(self._permanent_cap_loss_ledger)
                | set(self._permanent_cap_loss_floor)
                | set(self._permanent_cap_loss_unknown)
            )
            if (
                group not in tracked_groups
                and len(tracked_groups) >= _MAX_CAP_LOSS_LEDGER_GROUPS
            ):
                return self._bounded_cap_loss_details(
                    phase=bounded_phase,
                    metrics=self._cap_loss_metrics(batch),
                    unknown=max(len(batch), batch_unknown),
                )
            group_events = {}
            self._permanent_cap_loss_ledger[group] = group_events

        entry_count = self._cap_loss_ledger_entry_count()
        overflow: dict[str, dict[str, int]] = {}
        for fingerprint, counters in batch.items():
            existing = group_events.get(fingerprint)
            if existing is not None:
                group_events[fingerprint] = self._select_cap_loss_counters(
                    existing,
                    counters,
                )
                continue
            if entry_count >= _MAX_CAP_LOSS_LEDGER_ENTRIES:
                overflow[fingerprint] = counters
                continue
            group_events[fingerprint] = counters
            entry_count += 1

        if overflow:
            bounded_union = dict(group_events)
            bounded_union.update(overflow)
            self._merge_cap_loss_floor(
                group,
                self._cap_loss_metrics(bounded_union),
            )
            self._permanent_cap_loss_unknown[group] = max(
                self._permanent_cap_loss_unknown.get(group, 0),
                len(overflow),
            )
        if batch_unknown:
            self._permanent_cap_loss_unknown[group] = max(
                self._permanent_cap_loss_unknown.get(group, 0),
                batch_unknown,
            )
        return self._cap_loss_issue_details(group)

    def _build_cap_loss_ledger_checkpoint_state(self) -> dict[str, Any]:
        """Serialize only bounded fingerprints/counters into the encrypted checkpoint."""
        groups = []
        for group in sorted(
            set(self._permanent_cap_loss_ledger)
            | set(self._permanent_cap_loss_floor)
            | set(self._permanent_cap_loss_unknown)
        ):
            code, phase = group
            events = self._permanent_cap_loss_ledger.get(group, {})
            serialized_group: dict[str, Any] = {
                "code": code,
                _CAP_CODE_CANONICAL_GROUP_KEY: _CAP_CODE_CANONICAL_VERSION,
                "phase": phase,
                "events": [
                    {
                        "fingerprint": fingerprint,
                        **events[fingerprint],
                    }
                    for fingerprint in sorted(events)
                ],
                "unknown": max(0, self._permanent_cap_loss_unknown.get(group, 0)),
            }
            floor = self._permanent_cap_loss_floor.get(group)
            if floor is not None:
                serialized_group["floor"] = dict(floor)
            groups.append(serialized_group)
        return {
            "version": _CAP_LOSS_LEDGER_VERSION,
            "groups": groups,
        }

    def _restore_cap_loss_ledger(self, state: Any) -> None:
        """Restore a bounded private cap ledger; malformed state degrades completeness closed."""
        if not isinstance(state, dict):
            return
        payload = state.get(_CAP_LOSS_LEDGER_CHECKPOINT_KEY)
        if payload is None:
            return
        invalid = not isinstance(payload, dict) or (
            isinstance(payload, dict)
            and payload.get("version") != _CAP_LOSS_LEDGER_VERSION
        )
        raw_groups = payload.get("groups", []) if isinstance(payload, dict) else []
        if not isinstance(raw_groups, list):
            raw_groups = []
            invalid = True

        restored_entries = self._cap_loss_ledger_entry_count()
        for raw_group in raw_groups[:_MAX_CAP_LOSS_LEDGER_GROUPS]:
            if not isinstance(raw_group, dict):
                invalid = True
                continue
            code = raw_group.get("code")
            raw_code_version = raw_group.get(_CAP_CODE_CANONICAL_GROUP_KEY)
            phase = raw_group.get("phase")
            raw_events = raw_group.get("events", [])
            raw_unknown = raw_group.get("unknown", 0)
            raw_floor = raw_group.get("floor")
            if (
                not isinstance(code, str)
                or not code
                or len(code) > 160
                or (
                    raw_code_version is not None
                    and (
                        not isinstance(raw_code_version, int)
                        or isinstance(raw_code_version, bool)
                        or raw_code_version != _CAP_CODE_CANONICAL_VERSION
                    )
                )
                or not isinstance(phase, str)
                or len(phase) > 80
                or not isinstance(raw_events, list)
                or not isinstance(raw_unknown, int)
                or isinstance(raw_unknown, bool)
                or raw_unknown < 0
                or raw_unknown > _MAX_COLLECTOR_COUNTER
                or (raw_floor is not None and not isinstance(raw_floor, dict))
            ):
                invalid = True
                continue
            canonical_code = (
                code
                if raw_code_version == _CAP_CODE_CANONICAL_VERSION
                and self._valid_canonical_cap_code(code)
                else self._canonical_cap_code(code)
            )
            if canonical_code is None:
                invalid = True
                continue
            group = (canonical_code, phase)
            events = self._permanent_cap_loss_ledger.setdefault(group, {})
            for raw_event in raw_events:
                if restored_entries >= _MAX_CAP_LOSS_LEDGER_ENTRIES:
                    invalid = True
                    break
                if not isinstance(raw_event, dict):
                    invalid = True
                    continue
                fingerprint = raw_event.get("fingerprint")
                counters = self._cap_loss_counters(raw_event)
                if counters is None:
                    invalid = True
                    continue
                if (
                    not isinstance(fingerprint, str)
                    or not self._valid_cap_loss_fingerprint(fingerprint)
                ):
                    invalid = True
                    continue
                existing = events.get(fingerprint)
                if existing is None:
                    events[fingerprint] = counters
                    restored_entries += 1
                else:
                    events[fingerprint] = self._select_cap_loss_counters(
                        existing,
                        counters,
                    )
            if isinstance(raw_floor, dict):
                floor: dict[str, int] = {}
                for name in ("event_count", "discovered", "retained", "dropped"):
                    value = self._bounded_nonnegative_int(raw_floor.get(name))
                    if value is None:
                        invalid = True
                        break
                    floor[name] = value
                else:
                    if floor["retained"] + floor["dropped"] > floor["discovered"]:
                        invalid = True
                    else:
                        self._merge_cap_loss_floor(group, floor)
                        raw_unknown = max(raw_unknown, 1)
            if raw_unknown:
                self._permanent_cap_loss_unknown[group] = max(
                    self._permanent_cap_loss_unknown.get(group, 0),
                    raw_unknown,
                )

        if len(raw_groups) > _MAX_CAP_LOSS_LEDGER_GROUPS:
            invalid = True
        if invalid and not any(
            issue.code == "resume_cap_loss_ledger_invalid"
            and issue.stage == PipelineStage.CRAWL.value
            for issue in self._completeness_issues
        ):
            self._add_completeness_issue(
                code="resume_cap_loss_ledger_invalid",
                stage=PipelineStage.CRAWL.value,
                message="The permanent cap-loss resume ledger was invalid or truncated",
                affected_count=1,
                details={
                    "truncated": True,
                    "truncated_candidates_unknown": 1,
                },
            )

    @staticmethod
    def _has_pending_resume_frontier(state: dict[str, Any]) -> bool:
        """Reject resumable claims that do not carry concrete pending work."""
        pending_pages = state.get("pending_pages")
        if isinstance(pending_pages, list) and bool(pending_pages):
            return True
        if isinstance(state.get("inflight_page"), dict):
            return True
        return state.get("pending") is True

    @classmethod
    def _checkpoint_has_pending_crawl_frontier(
        cls,
        state: Any,
        *,
        phase_name: str | None = None,
    ) -> bool:
        """Validate that a checkpoint actually sealed at least one bounded crawl frontier."""
        if not isinstance(state, dict):
            return False
        if cls._has_pending_resume_frontier(state):
            return True
        seed_states = state.get("crawl_seed_phase_states")
        if not isinstance(seed_states, dict):
            return False
        completed_seeds = {
            seed
            for seed in state.get("crawl_complete_seeds", [])
            if isinstance(seed, str)
        } if isinstance(state.get("crawl_complete_seeds"), list) else set()
        raw_completed_phases = state.get("crawl_complete_seed_phases")
        completed_phases = (
            {
                seed: {
                    phase
                    for phase in phases
                    if isinstance(phase, str)
                }
                for seed, phases in raw_completed_phases.items()
                if isinstance(seed, str) and isinstance(phases, list)
            }
            if isinstance(raw_completed_phases, dict)
            else {}
        )
        inspected = 0
        for seed_url, phase_states in seed_states.items():
            if not isinstance(seed_url, str) or seed_url in completed_seeds:
                continue
            if not isinstance(phase_states, dict):
                continue
            for candidate_phase, phase_state in phase_states.items():
                if candidate_phase in completed_phases.get(seed_url, set()):
                    continue
                if phase_name is not None and candidate_phase != phase_name:
                    continue
                inspected += 1
                if inspected > _MAX_CHECKPOINT_CRAWL_FRONTIERS:
                    return False
                if (
                    isinstance(phase_state, dict)
                    and cls._has_pending_resume_frontier(phase_state)
                ):
                    return True
        return False

    def _build_completeness(self) -> AnalysisCompleteness:
        issues = list(self._completeness_issues)
        return AnalysisCompleteness(
            status=(CompletenessStatus.PARTIAL if issues else CompletenessStatus.COMPLETE),
            issues=issues,
        )

    def _promote_analysis_events(self, events: object) -> None:
        """Promote bounded rule-engine telemetry into the report completeness contract."""
        if not isinstance(events, list):
            return
        normalized = [dict(event) for event in events if isinstance(event, dict)]
        normalized.sort(
            key=lambda event: json.dumps(event, sort_keys=True, default=str, separators=(",", ":"))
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
            self._add_completeness_issue(
                code=code,
                stage=PipelineStage.ANALYZE.value,
                message=message,
                affected_count=1,
                details=event,
            )

    def _restore_checkpoint_mappings(self, checkpoint: PipelineCheckpoint) -> None:
        """Restore line mappers and source maps from a checkpoint."""
        self._line_mappers = {
            content_hash: LineMapper.from_dict(data)
            for content_hash, data in checkpoint.line_mappers.items()
        }
        self._sourcemaps = {
            content_hash: SourceMapInfo.from_dict(data)
            for content_hash, data in checkpoint.sourcemaps.items()
        }

    async def _restore_assets(
        self,
        asset_hashes: list[str],
        normalized_hashes: set[str] | None = None,
    ) -> list[JSAsset]:
        """Restore only assets whose durable metadata and required source still exist."""
        assets: list[JSAsset] = []
        if not self._artifact_store:
            return assets

        for content_hash in asset_hashes:
            asset = await self._artifact_store.get_asset_meta(content_hash)
            if not asset:
                self._resume_missing_asset_hashes.add(content_hash)
                continue
            original_content = await self._artifact_store.get_js(
                content_hash
            )
            if original_content is None:
                self._resume_missing_asset_hashes.add(content_hash)
                asset.content = b""
            else:
                content = original_content
                normalized_is_durable = (
                    normalized_hashes is None
                    or content_hash in normalized_hashes
                )
                if (
                    normalized_is_durable
                    and asset.normalized_hash
                    and asset.normalized_hash != content_hash
                ):
                    normalized_content = (
                        await self._artifact_store.get_js(
                            asset.normalized_hash
                        )
                    )
                    if normalized_content is None:
                        self._resume_missing_normalized_hashes.add(
                            content_hash
                        )
                    else:
                        content = normalized_content
                asset.content = content
            if asset.sourcemap_hash:
                sourcemap_content = await self._artifact_store.get_sourcemap(
                    content_hash,
                    asset.sourcemap_hash,
                )
                if sourcemap_content is not None:
                    asset.sourcemap_content = sourcemap_content
            assets.append(asset)

        self._assets = assets
        return assets

    async def _restore_parse_results(
        self,
        assets: list[JSAsset],
        allowed_hashes: set[str] | None = None,
    ) -> None:
        """Restore cached ASTs and remember every legacy claim that needs source reconstruction."""
        if not self._artifact_store:
            return

        for asset in assets:
            if allowed_hashes is not None and asset.content_hash not in allowed_hashes:
                continue
            if not asset.ast_hash:
                if asset.parse_success:
                    self._resume_missing_ast_hashes.add(asset.content_hash)
                continue
            try:
                ast = await self._artifact_store.get_ast(asset.content_hash, asset.ast_hash)
            except (InvalidTag, ValueError) as exc:
                logger.warning(
                    "resume_ast_invalid",
                    url=asset.url[:120],
                    error=type(exc).__name__,
                )
                ast = None
            if not ast:
                self._resume_missing_ast_hashes.add(asset.content_hash)
                continue
            self._parse_results[asset.content_hash] = ParseResult(
                success=True,
                ast=ast,
                errors=list(asset.parse_errors),
                partial=bool(ast.get("partial") or ast.get("regex_fallback")),
                parser_used="cache",
            )

    def _stage_at_least(self, checkpoint_stage: str, target_stage: PipelineStage) -> bool:
        """Check whether a checkpoint has reached at least a target stage."""
        stage_lookup = {stage.value: index for index, stage in enumerate(_STAGE_ORDER)}
        return stage_lookup.get(checkpoint_stage, -1) >= stage_lookup[target_stage.value]

    async def _store_reference_body(
        self,
        content: bytes,
        url: str,
        kind: _ReferenceBodyKind,
    ) -> JSReferenceBodyRef:
        """Seal one producer body and return its exact authenticated descriptor."""
        if self._artifact_store is None:
            raise RuntimeError("reference body artifact storage is unavailable")
        content_hash, _ = await self._artifact_store.store_js(content, url)
        descriptor = JSReferenceBodyRef(
            kind=kind,
            sha256=content_hash,
            plaintext_size=len(content),
        )
        if descriptor.sha256 != hashlib.sha256(content).hexdigest():
            raise ValueError("artifact store returned a mismatched body hash")
        return descriptor

    async def _seal_reference_body(self, ref: JSReference) -> JSReference:
        """Replace one raw reference body with an authenticated job-artifact descriptor."""
        if ref.body_ref is not None:
            return ref
        if ref.captured_content is not None:
            content = ref.captured_content
            kind: _ReferenceBodyKind = "captured_bytes"
            raw_updates = {"captured_content": None}
        elif ref.inline_content is not None:
            content = ref.inline_content.encode("utf-8")
            kind = "inline_utf8"
            raw_updates = {"inline_content": None}
        else:
            return ref
        descriptor = await self._store_reference_body(
            content,
            ref.url,
            kind,
        )
        return ref.model_copy(
            update={
                **raw_updates,
                "body_ref": descriptor,
            },
            deep=True,
        )

    async def _seal_reference_bodies(
        self,
        refs: Iterable[JSReference],
    ) -> list[JSReference]:
        """Seal raw bodies serially so store admission remains bounded and deterministic."""
        sealed: list[JSReference] = []
        for ref in refs:
            sealed.append(await self._seal_reference_body(ref))
        return sealed

    async def _migrate_checkpoint_reference_bodies(
        self,
        checkpoint: PipelineCheckpoint,
    ) -> PipelineCheckpoint:
        """Convert readable legacy raw references to schema-v2 descriptors in memory."""
        refs = await self._seal_reference_bodies(checkpoint.js_refs)
        return checkpoint.model_copy(
            update={
                "schema_version": 2,
                "js_refs": refs,
            },
            deep=True,
        )

    @staticmethod
    def _reference_body_descriptor_identity(
        ref: JSReference,
    ) -> tuple[str, int] | None:
        descriptor = ref.body_ref
        if descriptor is None:
            return None
        return descriptor.sha256, descriptor.plaintext_size

    @staticmethod
    def _reference_body_physical_identity(ref: JSReference) -> str | None:
        descriptor = ref.body_ref
        return descriptor.sha256 if descriptor is not None else None

    @staticmethod
    def _is_reference_body_size_mismatch(error: Exception) -> bool:
        """Separate descriptor-size claims from corruption of the shared SHA artifact."""
        if isinstance(error, AtomicReadLimitError):
            return True
        message = str(error)
        return (
            "JS cache plaintext size mismatch" in message
            or "invalid sealed artifact envelope" in message
        )

    def _reference_body_failure_refs(
        self,
        refs: list[JSReference],
        failed_ref: JSReference,
        integrity_error: Exception | None,
    ) -> list[JSReference]:
        """Fan physical failures out by SHA while keeping size claims descriptor-local."""
        failed_descriptor = self._reference_body_descriptor_identity(failed_ref)
        failed_sha = self._reference_body_physical_identity(failed_ref)
        if failed_descriptor is None or failed_sha is None:
            return [failed_ref]
        if (
            integrity_error is not None
            and self._is_reference_body_size_mismatch(integrity_error)
        ):
            return [
                ref
                for ref in refs
                if self._reference_body_descriptor_identity(ref)
                == failed_descriptor
            ]
        return [
            ref
            for ref in refs
            if self._reference_body_physical_identity(ref) == failed_sha
        ]

    @staticmethod
    def _reference_body_owner_phase(ref: JSReference) -> str:
        descriptor = ref.body_ref
        if descriptor is None:
            raise ValueError("reference body ownership requires a descriptor")
        return "static" if descriptor.kind == "inline_utf8" else "headless"

    def _record_reference_body_issue(
        self,
        *,
        refs: list[JSReference],
        integrity_error: Exception | None,
    ) -> CompletenessIssue:
        phases = sorted({
            self._reference_body_owner_phase(ref)
            for ref in refs
        })
        kinds = sorted({
            ref.body_ref.kind
            for ref in refs
            if ref.body_ref is not None
        })
        code = (
            "reference_body_integrity_failure"
            if integrity_error is not None
            else "reference_body_unavailable"
        )
        message = (
            "An authenticated JavaScript body artifact failed integrity validation"
            if integrity_error is not None
            else "An authenticated JavaScript body artifact was unavailable"
        )
        details: dict[str, Any] = {
            "kinds": kinds,
            "owner_phases": phases,
        }
        if integrity_error is not None:
            details["error_type"] = type(integrity_error).__name__
        self._add_completeness_issue(
            code=code,
            stage=PipelineStage.DOWNLOAD.value,
            message=message,
            retryable=True,
            affected_count=len(refs),
            details=details,
        )
        self._retry_barriers.add(PipelineStage.CRAWL.value)
        return CompletenessIssue(
            code=code,
            stage=PipelineStage.DOWNLOAD.value,
            message=message,
            retryable=True,
            affected_count=len(refs),
            details=details,
        )

    def _checkpoint_completeness_after_body_failure(
        self,
        checkpoint: PipelineCheckpoint,
    ) -> AnalysisCompleteness:
        issues = list(checkpoint.completeness.issues)
        known = {
            self._completeness_issue_key(issue)
            for issue in issues
        }
        for issue in self._completeness_issues:
            key = self._completeness_issue_key(issue)
            if key in known:
                continue
            issues.append(issue)
            known.add(key)
        return AnalysisCompleteness(
            status=(
                CompletenessStatus.PARTIAL
                if issues
                else CompletenessStatus.COMPLETE
            ),
            issues=issues,
        )

    def _invalidate_reference_body_checkpoint(
        self,
        checkpoint: PipelineCheckpoint,
        seed_urls: list[str],
        failed_refs: list[JSReference],
    ) -> PipelineCheckpoint:
        """Remove failed bodies and reopen only their authoritative collector phases."""
        failed_identities = {
            identity
            for ref in failed_refs
            if (
                identity := self._reference_body_descriptor_identity(ref)
            ) is not None
        }
        owner_phases = {
            self._reference_body_owner_phase(ref)
            for ref in failed_refs
        }
        state = dict(checkpoint.stage_state or {})
        completed_seeds = {
            seed
            for seed in state.get("crawl_complete_seeds", [])
            if isinstance(seed, str)
        }
        completed_seed_phases = {
            seed: {
                phase
                for phase in phases
                if isinstance(phase, str)
            }
            for seed, phases in (
                state.get("crawl_complete_seed_phases", {}) or {}
            ).items()
            if isinstance(seed, str) and isinstance(phases, list)
        }
        phase_states = self._parse_crawl_phase_states(
            state.get("crawl_seed_phase_states", {})
        )
        configured_phases = {"static", "manifest"}
        if self.config.crawler.use_headless:
            configured_phases.add("headless")
        for seed_url in dict.fromkeys(seed_urls):
            was_complete = seed_url in completed_seeds
            completed_seeds.discard(seed_url)
            completed_phases = completed_seed_phases.setdefault(
                seed_url,
                set(),
            )
            if was_complete:
                completed_phases.update(configured_phases)
            completed_phases.difference_update(owner_phases)
            if not completed_phases:
                completed_seed_phases.pop(seed_url, None)
            seed_phase_states = phase_states.get(seed_url)
            if seed_phase_states is None:
                continue
            for phase in owner_phases:
                seed_phase_states.pop(phase, None)
            if not seed_phase_states:
                phase_states.pop(seed_url, None)

        state["crawl_complete_seeds"] = sorted(completed_seeds)
        state["crawl_complete_seed_phases"] = {
            seed: sorted(phases)
            for seed, phases in completed_seed_phases.items()
            if phases
        }
        if phase_states:
            state["crawl_seed_phase_states"] = phase_states
        else:
            state.pop("crawl_seed_phase_states", None)
        for key in (
            *_CRAWL_IN_PROGRESS_CHECKPOINT_KEYS,
            "download_complete_urls",
            _DOWNLOAD_REF_KEYS_VERSION_STATE_KEY,
            _DOWNLOAD_REF_KEYS_STATE_KEY,
            "normalize_complete_hashes",
            "parse_complete_hashes",
            "analyze_complete_hashes",
        ):
            state.pop(key, None)

        return checkpoint.model_copy(
            update={
                "stage": "",
                "js_refs": [
                    ref
                    for ref in checkpoint.js_refs
                    if self._reference_body_descriptor_identity(ref)
                    not in failed_identities
                ],
                "asset_hashes": [],
                "line_mappers": {},
                "sourcemaps": {},
                "findings": [],
                "stage_state": state,
                "completeness": self._checkpoint_completeness_after_body_failure(
                    checkpoint
                ),
            },
            deep=True,
        )

    async def _publish_reference_body_invalidation(
        self,
        checkpoint: PipelineCheckpoint,
        *,
        integrity_error: Exception | None,
    ) -> None:
        """Publish one forced invalidation without replacing a primary integrity error."""
        self._checkpoint_snapshot = checkpoint
        if self._finding_store is None:
            return
        try:
            await self._finding_store.store_checkpoint(checkpoint)
        except Exception as secondary:
            logger.warning(
                "reference_body_invalidation_store_error",
                job_id=self.job_id,
                error=str(secondary),
                primary=(
                    type(integrity_error).__name__
                    if integrity_error is not None
                    else "missing_artifact"
                ),
            )

    async def _validate_checkpoint_reference_bodies(
        self,
        checkpoint: PipelineCheckpoint,
        seed_urls: list[str],
    ) -> PipelineCheckpoint:
        """Authenticate every descriptor before trusting its completed crawl ownership."""
        if self._artifact_store is None:
            return checkpoint
        descriptor_groups: dict[tuple[str, int], list[JSReference]] = {}
        for ref in checkpoint.js_refs:
            identity = self._reference_body_descriptor_identity(ref)
            if identity is None:
                continue
            descriptor_groups.setdefault(identity, []).append(ref)

        missing_shas: set[str] = set()
        for refs in descriptor_groups.values():
            ref = refs[0]
            descriptor = ref.body_ref
            if descriptor is None:
                continue
            try:
                content = await self._artifact_store.get_js_exact(
                    descriptor.sha256,
                    descriptor.plaintext_size,
                )
            except (InvalidTag, ValueError) as integrity_error:
                failed_refs = self._reference_body_failure_refs(
                    checkpoint.js_refs,
                    ref,
                    integrity_error,
                )
                self._record_reference_body_issue(
                    refs=failed_refs,
                    integrity_error=integrity_error,
                )
                invalidated = self._invalidate_reference_body_checkpoint(
                    checkpoint,
                    seed_urls,
                    failed_refs,
                )
                await self._publish_reference_body_invalidation(
                    invalidated,
                    integrity_error=integrity_error,
                )
                raise
            if content is None:
                missing_shas.add(descriptor.sha256)
        missing_refs = [
            ref
            for ref in checkpoint.js_refs
            if self._reference_body_physical_identity(ref) in missing_shas
        ]
        if not missing_refs:
            return checkpoint
        self._record_reference_body_issue(
            refs=missing_refs,
            integrity_error=None,
        )
        invalidated = self._invalidate_reference_body_checkpoint(
            checkpoint,
            seed_urls,
            missing_refs,
        )
        await self._publish_reference_body_invalidation(
            invalidated,
            integrity_error=None,
        )
        return invalidated

    async def _invalidate_active_reference_body(
        self,
        *,
        ref: JSReference,
        js_refs: list[JSReference],
        integrity_error: Exception | None,
    ) -> list[JSReference]:
        """Invalidate a descriptor that disappeared or failed after checkpoint load."""
        failed_refs = self._reference_body_failure_refs(
            js_refs,
            ref,
            integrity_error,
        )
        self._record_reference_body_issue(
            refs=failed_refs,
            integrity_error=integrity_error,
        )
        seed_urls = (
            list(self._checkpoint_snapshot.seed_urls)
            if self._checkpoint_snapshot is not None
            else list(self._seed_urls)
        )
        if self._checkpoint_snapshot is not None:
            base = self._checkpoint_snapshot.model_copy(
                update={
                    "schema_version": 2,
                    "js_refs": list(js_refs),
                    "completeness": (
                        self._checkpoint_completeness_after_body_failure(
                            self._checkpoint_snapshot
                        )
                    ),
                },
                deep=True,
            )
        else:
            base = PipelineCheckpoint(
                schema_version=2,
                job_id=self.job_id,
                seed_urls=seed_urls,
                stage=PipelineStage.CRAWL.value,
                js_refs=list(js_refs),
                stage_state=build_stage_state_with_resume_signature(
                    self._crawl_stage_state,
                    self._resume_signature,
                ),
                completeness=self._build_completeness(),
            )
        invalidated = self._invalidate_reference_body_checkpoint(
            base,
            seed_urls,
            failed_refs,
        )
        js_refs[:] = list(invalidated.js_refs)
        await self._publish_reference_body_invalidation(
            invalidated,
            integrity_error=integrity_error,
        )
        return failed_refs

    def _collector_body_sink_kwargs(self) -> dict[str, Any]:
        if self._artifact_store is None:
            return {}
        return {"body_sink": self._store_reference_body}

    @staticmethod
    def _is_legacy_bodyless_headless_ref(ref: JSReference) -> bool:
        """Identify old browser refs that persisted no authenticated body authority."""
        return (
            ref.method == LoadMethod.NETWORK_CAPTURE
            and ref.inline_content is None
            and ref.captured_content is None
            and getattr(ref, "body_ref", None) is None
        )

    @staticmethod
    def _invalidate_completed_headless_progress(
        seed_urls: list[str],
        completed_seeds: set[str],
        completed_seed_phases: dict[str, set[str]],
        phase_states: dict[str, dict[str, dict[str, Any]]],
    ) -> None:
        """Reopen only headless ownership for every seed affected by a legacy checkpoint."""
        for seed_url in dict.fromkeys(seed_urls):
            was_complete = seed_url in completed_seeds
            if was_complete:
                completed_seeds.discard(seed_url)
            completed_phases = completed_seed_phases.setdefault(seed_url, set())
            if was_complete:
                completed_phases.update({"static", "manifest"})
            completed_phases.discard("headless")
            if not completed_phases:
                completed_seed_phases.pop(seed_url, None)
            seed_phase_states = phase_states.get(seed_url)
            if seed_phase_states is not None:
                seed_phase_states.pop("headless", None)
                if not seed_phase_states:
                    phase_states.pop(seed_url, None)

    def _migrate_legacy_bodyless_headless_checkpoint(
        self,
        checkpoint: PipelineCheckpoint,
        seed_urls: list[str],
    ) -> PipelineCheckpoint:
        """Downgrade derived work when an old checkpoint completed bodyless headless refs."""
        if not self.config.crawler.use_headless or not any(
            self._is_legacy_bodyless_headless_ref(ref)
            for ref in checkpoint.js_refs
        ):
            return checkpoint

        state = dict(checkpoint.stage_state or {})
        completed_seeds = {
            seed
            for seed in state.get("crawl_complete_seeds", [])
            if isinstance(seed, str)
        }
        completed_seed_phases = {
            seed: {
                phase
                for phase in phases
                if isinstance(phase, str)
            }
            for seed, phases in (
                state.get("crawl_complete_seed_phases", {}) or {}
            ).items()
            if isinstance(seed, str) and isinstance(phases, list)
        }
        phase_states = self._parse_crawl_phase_states(
            state.get("crawl_seed_phase_states", {})
        )
        self._invalidate_completed_headless_progress(
            seed_urls,
            completed_seeds,
            completed_seed_phases,
            phase_states,
        )
        state["crawl_complete_seeds"] = sorted(completed_seeds)
        state["crawl_complete_seed_phases"] = {
            seed: sorted(phases)
            for seed, phases in completed_seed_phases.items()
            if phases
        }
        if phase_states:
            state["crawl_seed_phase_states"] = phase_states
        else:
            state.pop("crawl_seed_phase_states", None)
        for key in (
            *_CRAWL_IN_PROGRESS_CHECKPOINT_KEYS,
            "download_complete_urls",
            _DOWNLOAD_REF_KEYS_VERSION_STATE_KEY,
            _DOWNLOAD_REF_KEYS_STATE_KEY,
            "normalize_complete_hashes",
            "parse_complete_hashes",
            "analyze_complete_hashes",
        ):
            state.pop(key, None)

        return checkpoint.model_copy(
            update={
                "stage": "",
                "js_refs": [
                    ref
                    for ref in checkpoint.js_refs
                    if not self._is_legacy_bodyless_headless_ref(ref)
                ],
                "asset_hashes": [],
                "line_mappers": {},
                "sourcemaps": {},
                "findings": [],
                "stage_state": state,
            },
            deep=True,
        )

    async def _stage_crawl(
        self,
        seed_urls: list[str],
        existing_refs: list[JSReference] | None = None,
        completed_seeds: set[str] | None = None,
        completed_seed_phases: dict[str, set[str]] | None = None,
        partial_seed_phase_states: dict[str, dict[str, dict[str, Any]]] | None = None,
    ) -> list[JSReference]:
        """Crawl for JS references."""
        self.progress.start_stage(PipelineStage.CRAWL, len(seed_urls))

        restored_refs = list(existing_refs or [])
        legacy_bodyless_headless = (
            self.config.crawler.use_headless
            and any(
                self._is_legacy_bodyless_headless_ref(ref)
                for ref in restored_refs
            )
        )
        if legacy_bodyless_headless:
            restored_refs = [
                ref
                for ref in restored_refs
                if not self._is_legacy_bodyless_headless_ref(ref)
            ]
        js_refs = self._coalesce_js_refs(restored_refs)
        completed = set(completed_seeds or [])
        partial_seed_phases = {
            url: set(phases)
            for url, phases in (completed_seed_phases or {}).items()
            if url not in completed and phases
        }
        phase_states = {
            url: {
                phase: dict(state)
                for phase, state in phases.items()
                if isinstance(phase, str) and isinstance(state, dict)
            }
            for url, phases in (partial_seed_phase_states or {}).items()
            if url not in completed and isinstance(phases, dict)
        }
        if legacy_bodyless_headless:
            self._invalidate_completed_headless_progress(
                seed_urls,
                completed,
                partial_seed_phases,
                phase_states,
            )
        checkpoint_schedule = _CrawlCheckpointSchedule()

        for ref in js_refs:
            self.dedup.add_url(ref.url)

        for url in seed_urls:
            if url in completed:
                self.progress.update(1)
                continue

            async def _phase_callback(
                phase_name: str,
                accumulated_refs: list[JSReference],
                phase_state: set[str],
                target_url: str = url,
            ) -> None:
                partial_seed_phases[target_url] = set(phase_state)
                phase_states.setdefault(target_url, {}).pop(phase_name, None)
                checkpoint_refs = self._coalesce_js_refs(
                    [*js_refs, *accumulated_refs]
                )
                await self._store_checkpoint(
                    "",
                    seed_urls,
                    js_refs=checkpoint_refs,
                    stage_state=self._build_crawl_stage_state(
                        completed,
                        partial_seed_phases,
                        phase_states,
                    ),
                )

            async def _ref_callback(
                phase_name: str,
                accumulated_refs: list[JSReference],
                phase_state: set[str],
                target_url: str = url,
            ) -> None:
                partial_seed_phases[target_url] = set(phase_state)
                checkpoint_refs = self._coalesce_js_refs(
                    [*js_refs, *accumulated_refs]
                )
                await self._store_checkpoint(
                    "",
                    seed_urls,
                    js_refs=checkpoint_refs,
                    stage_state=self._build_crawl_stage_state(
                        completed,
                        partial_seed_phases,
                        phase_states,
                        in_progress_seed=target_url,
                        in_progress_phase=phase_name,
                        in_progress_ref_count=len(checkpoint_refs),
                    ),
                )

            async def _page_callback(
                phase_name: str,
                accumulated_refs: list[JSReference],
                phase_progress_state: set[str],
                collector_state: dict[str, Any],
                target_url: str = url,
            ) -> None:
                partial_seed_phases[target_url] = set(phase_progress_state)
                phase_states.setdefault(target_url, {})[phase_name] = dict(
                    collector_state or {}
                )
                checkpoint_refs = self._coalesce_js_refs(
                    [*js_refs, *accumulated_refs]
                )
                await self._store_checkpoint(
                    "",
                    seed_urls,
                    js_refs=checkpoint_refs,
                    stage_state=self._build_crawl_stage_state(
                        completed,
                        partial_seed_phases,
                        phase_states,
                        in_progress_seed=target_url,
                        in_progress_phase=phase_name,
                        in_progress_ref_count=len(checkpoint_refs),
                    ),
                )

            refs = await self._crawl_url(
                url,
                completed_phases=partial_seed_phases.get(url, set()),
                phase_states=phase_states.get(url, {}),
                on_phase_complete=_phase_callback,
                on_ref_discovered=_ref_callback,
                on_page_complete=_page_callback,
                known_refs=None,
                checkpoint_schedule=checkpoint_schedule,
                defer_coalescing=True,
            )
            js_refs.extend(refs)
            seed_incomplete = bool(self._incomplete_crawl_phases.pop(url, None))
            if seed_incomplete:
                # DQ-C06: a phase had a transient failure -> keep the seed PARTIAL so --resume re-runs
                # ONLY the failed phase. partial_seed_phases[url] already records the phases that DID
                # complete (set by their _phase_callback), so completed phases are not re-run.
                self._retry_barriers.add("")
            else:
                completed.add(url)
                partial_seed_phases.pop(url, None)
                phase_states.pop(url, None)
            if checkpoint_schedule.advance():
                await self._store_checkpoint(
                    "",
                    seed_urls,
                    js_refs=self._coalesce_js_refs(js_refs),
                    stage_state=self._build_crawl_stage_state(
                        completed,
                        partial_seed_phases,
                        phase_states,
                    ),
                )
            self.progress.update(1)

        js_refs = self._coalesce_js_refs(js_refs)
        final_state = self._build_crawl_stage_state(
            completed,
            partial_seed_phases,
            phase_states,
        )
        checkpoint_schedule.mark_forced()
        await self._store_checkpoint(
            "",
            seed_urls,
            js_refs=js_refs,
            stage_state=final_state,
        )
        self.progress.complete_stage()
        self._crawl_stage_state = final_state
        if len(completed) == len(set(seed_urls)):
            self._retry_barriers.discard("")
            self._resolve_restored_retryable_stage(PipelineStage.CRAWL.value)
        else:
            self._retry_barriers.add("")
        logger.info("crawl_complete", js_refs=len(js_refs))

        return js_refs

    def _build_crawl_stage_state(
        self,
        completed_seeds: set[str],
        partial_seed_phases: dict[str, set[str]],
        partial_seed_phase_states: dict[str, dict[str, dict[str, Any]]] | None = None,
        in_progress_seed: str = "",
        in_progress_phase: str = "",
        in_progress_ref_count: int = 0,
    ) -> dict[str, Any]:
        """Serialize crawl-progress state for partial resume."""
        state: dict[str, Any] = {
            "crawl_complete_seeds": sorted(completed_seeds),
            "crawl_complete_seed_phases": {
                url: sorted(phases)
                for url, phases in partial_seed_phases.items()
                if phases and url not in completed_seeds
            },
        }
        if partial_seed_phase_states:
            state["crawl_seed_phase_states"] = {
                seed_url: {
                    phase_name: dict(phase_state)
                    for phase_name, phase_state in phases.items()
                    if phase_state and seed_url not in completed_seeds
                }
                for seed_url, phases in partial_seed_phase_states.items()
                if phases and seed_url not in completed_seeds
            }
        if in_progress_seed:
            state["crawl_in_progress_seed"] = in_progress_seed
            state["crawl_in_progress_phase"] = in_progress_phase
            state["crawl_in_progress_ref_count"] = in_progress_ref_count
        return state

    def _parse_crawl_phase_states(
        self,
        raw_state: Any,
    ) -> dict[str, dict[str, dict[str, Any]]]:
        """Validate serialized crawl phase resume state from checkpoints."""
        parsed: dict[str, dict[str, dict[str, Any]]] = {}
        if not isinstance(raw_state, dict):
            return parsed

        for seed_url, phase_map in raw_state.items():
            if not isinstance(seed_url, str) or not isinstance(phase_map, dict):
                continue
            parsed_phase_map: dict[str, dict[str, Any]] = {}
            for phase_name, phase_state in phase_map.items():
                if not isinstance(phase_name, str) or not isinstance(phase_state, dict):
                    continue
                parsed_phase_map[phase_name] = dict(phase_state)
            if parsed_phase_map:
                parsed[seed_url] = parsed_phase_map
        return parsed

    async def _crawl_url(
        self,
        url: str,
        completed_phases: set[str] | None = None,
        phase_states: dict[str, dict[str, Any]] | None = None,
        on_phase_complete: Callable[[str, list[JSReference], set[str]], Any] | None = None,
        on_ref_discovered: Callable[[str, list[JSReference], set[str]], Any] | None = None,
        on_page_complete: Callable[[str, list[JSReference], set[str], dict[str, Any]], Any] | None = None,
        known_refs: list[JSReference] | None = None,
        checkpoint_schedule: _CrawlCheckpointSchedule | None = None,
        defer_coalescing: bool = False,
    ) -> list[JSReference]:
        """Crawl a single URL for JS references."""
        raw_refs: list[JSReference] = []
        known_by_resource: dict[str, list[JSReference]] = {}
        for known_ref in known_refs or []:
            identity = self.dedup.resource_url_identity(known_ref.url)
            known_by_resource.setdefault(identity, []).append(known_ref)
        touched_known_resources: set[str] = set()
        completed = set(completed_phases or [])
        self._incomplete_crawl_phases.pop(url, None)  # DQ-C06: fresh incomplete-phase tracking per run
        phase_state_map = {
            phase_name: dict(state)
            for phase_name, state in (phase_states or {}).items()
            if isinstance(phase_name, str) and isinstance(state, dict)
        }
        schedule = checkpoint_schedule or _CrawlCheckpointSchedule()
        phase_callback_failure: BaseException | None = None
        latest_collector_states: dict[str, dict[str, Any]] = {}

        def _snapshot_refs() -> list[JSReference]:
            if defer_coalescing:
                return list(raw_refs)
            known = [
                known_ref
                for identity in sorted(touched_known_resources)
                for known_ref in known_by_resource[identity]
            ]
            return self._coalesce_js_refs([*known, *raw_refs])

        async def _invoke_checkpoint_callback(
            callback: Callable[..., Any],
            *args: Any,
        ) -> None:
            nonlocal phase_callback_failure
            if phase_callback_failure is not None:
                raise phase_callback_failure
            try:
                result = callback(*args)
                if isawaitable(result):
                    await result
            except BaseException as exc:
                if phase_callback_failure is None:
                    phase_callback_failure = exc
                raise phase_callback_failure from None

        async def _force_ref_checkpoint(phase_name: str) -> None:
            if on_ref_discovered is None:
                return
            schedule.mark_forced()
            await _invoke_checkpoint_callback(
                on_ref_discovered,
                phase_name,
                _snapshot_refs(),
                set(completed),
            )

        is_safe, reason = await asyncio.to_thread(
            is_url_safe, url, True, self.config.scope.allow_private_ips
        )
        if not is_safe:
            if self.config.crawler.use_headless:
                self._note_runtime_observation_state("partial")
            logger.warning("seed_url_blocked", url=url[:100], reason=reason,
                           hint=ssrf_block_hint(reason))
            self._add_completeness_issue(
                code="crawl_url_blocked",
                stage=PipelineStage.CRAWL.value,
                message=f"Seed URL was not crawled: {reason}",
                affected_count=1,
            )
            return []

        static_cls = (
            MultiPageStaticCollector
            if self.config.crawler.max_depth > 0
            else StaticCollector
        )
        headless_cls = (
            HeadlessMultiPageCollector
            if self.config.crawler.max_depth > 0
            else HeadlessCollector
        )

        async def _run_phase(
            phase_name: str,
            collector_factory: Callable[[], Any],
        ) -> None:
            nonlocal phase_callback_failure
            if phase_name in completed:
                return
            collector = collector_factory()
            if phase_state_map.get(phase_name) and hasattr(collector, "load_resume_state"):
                collector.load_resume_state(phase_state_map[phase_name])
            if on_page_complete and (
                hasattr(collector, "on_page_complete")
                or hasattr(collector, "on_progress")
            ):
                async def _collector_page_callback(collector_state: dict[str, Any]) -> None:
                    latest_collector_states[phase_name] = collector_state
                    if schedule.advance():
                        self._merge_runtime_checkpoint_evidence(collector_state)
                        await _invoke_checkpoint_callback(
                            on_page_complete,
                            phase_name,
                            _snapshot_refs(),
                            set(completed),
                            dict(collector_state or {}),
                        )
                if hasattr(collector, "on_page_complete"):
                    collector.on_page_complete = _collector_page_callback
                else:
                    collector.on_progress = _collector_page_callback
            try:
                async with collector:
                    collected_refs = collector.collect(url, self.scope)
                    try:
                        async for ref in collected_refs:
                            ref = await self._seal_reference_body(ref)
                            self.dedup.add_url(ref.url)
                            resource_identity = self.dedup.resource_url_identity(
                                ref.url
                            )
                            if resource_identity in known_by_resource:
                                touched_known_resources.add(resource_identity)
                            raw_refs.append(ref)
                            if schedule.advance() and on_ref_discovered:
                                await _invoke_checkpoint_callback(
                                    on_ref_discovered,
                                    phase_name,
                                    _snapshot_refs(),
                                    set(completed),
                                )
                    finally:
                        close = getattr(collected_refs, "aclose", None)
                        if callable(close):
                            close_result = close()
                            if isawaitable(close_result):
                                await close_result
            except BaseException as exc:
                if phase_callback_failure is not None:
                    if exc is phase_callback_failure:
                        raise
                    raise phase_callback_failure from exc
                if (
                    isinstance(exc, Exception)
                    and phase_name != "headless"
                    and schedule.has_unpublished_events
                ):
                    latest_state = latest_collector_states.get(phase_name)
                    if latest_state is not None and on_page_complete is not None:
                        schedule.mark_forced()
                        self._merge_runtime_checkpoint_evidence(latest_state)
                        await _invoke_checkpoint_callback(
                            on_page_complete,
                            phase_name,
                            _snapshot_refs(),
                            set(completed),
                            dict(latest_state or {}),
                        )
                    else:
                        await _force_ref_checkpoint(phase_name)
                raise
            if phase_callback_failure is not None:
                raise phase_callback_failure
            nested = getattr(collector, "_collector", None)

            retryable, retryable_unknown = self._bounded_collector_records(
                "retryable_failures",
                collector=collector,
                nested=nested,
                phase_name=phase_name,
            )
            terminal, terminal_unknown = self._bounded_collector_records(
                "terminal_failures",
                collector=collector,
                nested=nested,
                phase_name=phase_name,
            )
            speculative_retryable = [
                failure
                for failure in retryable
                if failure.get("authority") == "speculative"
            ]
            speculative_terminal = [
                failure
                for failure in terminal
                if failure.get("authority") == "speculative"
            ]
            retryable = [
                failure
                for failure in retryable
                if failure.get("authority") != "speculative"
            ]
            terminal = [
                failure
                for failure in terminal
                if failure.get("authority") != "speculative"
            ]
            speculative_diagnostic_codes = {
                str(failure.get("code") or "crawl_terminal_failure")
                for failure in speculative_terminal
            }
            if speculative_retryable:
                speculative_diagnostic_codes.add("crawl_transient_failure")
            for diagnostic_code in sorted(speculative_diagnostic_codes):
                warning = (
                    f"crawl phase '{phase_name}' speculative probe telemetry: "
                    f"{diagnostic_code} (non-authoritative)"
                )
                if warning not in self._crawl_warnings:
                    self._crawl_warnings.append(warning)
            cap_events, cap_unknown = self._bounded_collector_records(
                "cap_events",
                collector=collector,
                nested=nested,
                phase_name=phase_name,
            )
            telemetry_unknown = {
                "retryable_failures": retryable_unknown,
                "terminal_failures": terminal_unknown,
                "cap_events": cap_unknown,
            }
            for telemetry_name, unknown in telemetry_unknown.items():
                if not unknown:
                    continue
                telemetry_retryable = telemetry_name == "retryable_failures"
                self._merge_collector_issue(
                    code=f"collector_{telemetry_name}_truncated",
                    message=(
                        f"Crawl phase {phase_name!r} supplied malformed or excess "
                        f"{telemetry_name} telemetry"
                    ),
                    retryable=telemetry_retryable,
                    affected_count=0,
                    details={
                        "phase": phase_name,
                        "truncated": True,
                        "truncated_candidates_lower_bound": 0,
                        "truncated_candidates_unknown": unknown,
                    },
                )

            # Optional extension telemetry must never turn a successful collector phase into a
            # retryable crawl failure. Keep the transport fault separate from evidence validity.
            runtime_telemetry_invalid = False

            def _runtime_attr(name: str, default: Any) -> Any:
                nonlocal runtime_telemetry_invalid
                try:
                    return getattr(collector, name, default)
                except Exception:
                    runtime_telemetry_invalid = True
                    return default

            def _bounded_evidence_map(
                raw: Any,
                *,
                limit: int,
                websocket: bool,
            ) -> list[dict[str, Any]] | None:
                nonlocal runtime_telemetry_invalid
                if raw is None:
                    return None
                if not isinstance(raw, dict):
                    runtime_telemetry_invalid = True
                    return None
                records: list[dict[str, Any]] = []
                try:
                    for identity, facts in islice(raw.items(), limit + 1):
                        if websocket:
                            records.append({"url": identity, "evidence": facts})
                            continue
                        if type(identity) is not tuple or len(identity) != 2:
                            records.append({"invalid": True})
                            runtime_telemetry_invalid = True
                            continue
                        records.append(
                            {
                                "method": identity[0],
                                "url": identity[1],
                                "evidence": facts,
                            }
                        )
                except Exception:
                    runtime_telemetry_invalid = True
                    records.append({"invalid": True})
                return records

            # Response facts, dispatch facts, and blocked actions share a key only in the
            # decoder's closed join; no untrusted fact iterable is materialized here.
            observed = _runtime_attr("observed_requests", None)
            observed_evidence = _runtime_attr("runtime_request_evidence", None)
            if observed_evidence is None:
                observed_evidence = _runtime_attr("observed_request_evidence", None)
            dispatched = _runtime_attr("dispatched_requests", None)
            observed_ws = _runtime_attr("observed_websockets", None)
            websocket_evidence = _runtime_attr("websocket_evidence", None)
            dispatched_ws = _runtime_attr("dispatched_websockets", None)
            state_change_attempt_count = _runtime_attr(
                "state_change_attempt_count", 0
            )
            state_change_attempts_dropped = _runtime_attr(
                "state_change_attempts_dropped", 0
            )
            blocked_state_changes = _runtime_attr("blocked_state_changes", None)
            blocked_state_change_count = _runtime_attr(
                "blocked_state_change_count", 0
            )

            request_evidence_records = _bounded_evidence_map(
                observed_evidence,
                limit=_MAX_CHECKPOINT_RUNTIME_REQUESTS,
                websocket=False,
            )
            blocked_request_records: list[dict[str, Any]] | None = None
            if blocked_state_changes is not None:
                blocked_request_records = []
                if not isinstance(blocked_state_changes, (list, tuple)):
                    runtime_telemetry_invalid = True
                else:
                    try:
                        for item in islice(
                            blocked_state_changes,
                            _MAX_CHECKPOINT_RUNTIME_REQUESTS + 1,
                        ):
                            if not isinstance(item, dict):
                                runtime_telemetry_invalid = True
                                blocked_request_records.append({"invalid": True})
                                continue
                            blocked_request_records.append(
                                {
                                    "method": item.get("method"),
                                    "url": item.get("url"),
                                }
                            )
                    except Exception:
                        runtime_telemetry_invalid = True
                        blocked_request_records.append({"invalid": True})
            websocket_evidence_records = _bounded_evidence_map(
                websocket_evidence,
                limit=_MAX_CHECKPOINT_RUNTIME_WEBSOCKETS,
                websocket=True,
            )
            runtime_payload = {
                _RUNTIME_CHECKPOINT_KEY: {
                    "version": _RUNTIME_CHECKPOINT_VERSION,
                    "observed_requests": observed if observed is not None else [],
                    **(
                        {"request_evidence": request_evidence_records}
                        if request_evidence_records is not None
                        else {}
                    ),
                    "dispatched_requests": dispatched if dispatched is not None else [],
                    **(
                        {"blocked_requests": blocked_request_records}
                        if blocked_request_records is not None
                        else {}
                    ),
                    "observed_websockets": (
                        observed_ws if observed_ws is not None else []
                    ),
                    **(
                        {"websocket_evidence": websocket_evidence_records}
                        if websocket_evidence_records is not None
                        else {}
                    ),
                    "dispatched_websockets": (
                        dispatched_ws if dispatched_ws is not None else []
                    ),
                    "blocked_state_change_count": (
                        blocked_state_change_count
                    ),
                    "state_change_attempt_count": state_change_attempt_count,
                    "state_change_attempts_dropped": state_change_attempts_dropped,
                    "invalid": runtime_telemetry_invalid,
                }
            }
            self._merge_runtime_checkpoint_evidence(runtime_payload)
            if runtime_telemetry_invalid:
                self._mark_runtime_observation_invalid()
            if observed is not None:
                self._note_runtime_observation_state(
                    "partial"
                    if retryable
                    or terminal
                    or cap_events
                    or any(telemetry_unknown.values())
                    else "collected"
                )

            final_resume_state: dict[str, Any] = {}
            if hasattr(collector, "export_resume_state"):
                raw_resume_state = collector.export_resume_state()
                if isinstance(raw_resume_state, dict):
                    final_resume_state = dict(raw_resume_state)
                    self._merge_runtime_checkpoint_evidence(final_resume_state)
            has_durable_frontier = (
                bool(final_resume_state)
                and self._has_pending_resume_frontier(final_resume_state)
            )
            recoverable_cap = any(
                bool(event.get("resumable"))
                and max(0, int(event.get("dropped", 0))) > 0
                and has_durable_frontier
                for event in cap_events
            )

            terminal_groups: dict[str, list[dict[str, Any]]] = {}
            for failure in terminal:
                code = str(failure.get("code") or "crawl_terminal_failure")
                terminal_groups.setdefault(code, []).append(failure)
            for code, failures in sorted(terminal_groups.items()):
                statuses = sorted({
                    int(status)
                    for status in (failure.get("status") for failure in failures)
                    if isinstance(status, int) and not isinstance(status, bool)
                })
                self._merge_collector_issue(
                    code=code,
                    message=(
                        f"Crawl phase {phase_name!r} lost coverage because one or more requests "
                        "were terminally rejected"
                    ),
                    affected_count=len(failures),
                    details={
                        "phase": phase_name,
                        "failure_count": len(failures),
                        "status_codes": statuses,
                    },
                )

            cap_groups: dict[str, list[dict[str, Any]]] = {}
            for event in cap_events:
                code = str(event.get("code") or "crawl_cap_reached")
                cap_groups.setdefault(code, []).append(event)
            for code, events in sorted(cap_groups.items()):
                recoverable_events: list[dict[str, Any]] = []
                permanent_events: list[dict[str, Any]] = []
                for event in events:
                    event_is_recoverable = (
                        bool(event.get("resumable"))
                        and max(0, int(event.get("dropped", 0))) > 0
                        and has_durable_frontier
                    )
                    (
                        recoverable_events
                        if event_is_recoverable
                        else permanent_events
                    ).append(event)

                for grouped_events, cap_retryable in (
                    (permanent_events, False),
                    (recoverable_events, True),
                ):
                    if not grouped_events:
                        continue
                    message = (
                        f"Crawl phase {phase_name!r} reached a deterministic "
                        "collection cap"
                    )
                    if not cap_retryable:
                        affected_count, permanent_details = (
                            self._record_permanent_cap_events(
                                code=code,
                                phase=phase_name,
                                events=grouped_events,
                                code_is_canonical=True,
                            )
                        )
                        self._replace_collector_issue(
                            code=code,
                            message=message,
                            affected_count=affected_count,
                            details=permanent_details,
                            code_is_canonical=True,
                        )
                        continue
                    discovered = sum(
                        max(0, int(event.get("discovered", 0)))
                        for event in grouped_events
                    )
                    retained = sum(
                        max(0, int(event.get("retained", 0)))
                        for event in grouped_events
                    )
                    dropped = sum(
                        max(0, int(event.get("dropped", 0)))
                        for event in grouped_events
                    )
                    self._merge_collector_issue(
                        code=code,
                        message=message,
                        retryable=True,
                        affected_count=dropped,
                        details={
                            "phase": phase_name,
                            "event_count": len(grouped_events),
                            "discovered": discovered,
                            "retained": retained,
                            "dropped": dropped,
                            "resumable_frontier": True,
                            "recovery_class": "retryable_frontier",
                            _CAP_CODE_CANONICAL_DETAIL_KEY: (
                                _CAP_CODE_CANONICAL_VERSION
                            ),
                        },
                    )

            # Retryable failures and explicitly resumable caps retain their exact pending frontier.
            # Absolute scan-profile caps are non-resumable and therefore complete the phase while
            # leaving the report partial through their completeness issue.
            keep_phase_incomplete = bool(retryable) or bool(retryable_unknown)
            if (
                recoverable_cap
                and final_resume_state
                and has_durable_frontier
            ):
                phase_state_map[phase_name] = final_resume_state
                if on_page_complete:
                    schedule.mark_forced()
                    self._merge_runtime_checkpoint_evidence(final_resume_state)
                    await _invoke_checkpoint_callback(
                        on_page_complete,
                        phase_name,
                        _snapshot_refs(),
                        set(completed),
                        final_resume_state,
                    )
                keep_phase_incomplete = True
            else:
                phase_state_map.pop(phase_name, None)

            if keep_phase_incomplete:
                self._incomplete_crawl_phases.setdefault(url, set()).add(phase_name)
                for f in retryable:
                    status = f.get("status")
                    self._crawl_warnings.append(
                        f"crawl phase '{phase_name}' incomplete: transient failure fetching "
                        f"{f.get('url', '?')} ({f.get('reason', 'error')})"
                        + (f" [HTTP {status}]" if status else "")
                        + " -- coverage may be incomplete; re-scan to recover it"
                    )
                    self._add_completeness_issue(
                        code="crawl_transient_failure",
                        stage=PipelineStage.CRAWL.value,
                        message=(
                            f"Crawl phase {phase_name!r} did not finish after a transient failure"
                        ),
                        retryable=True,
                        affected_count=1,
                        details={"phase": phase_name, "status": status or 0},
                    )
                await _force_ref_checkpoint(phase_name)
                return
            completed.add(phase_name)
            if schedule.advance() and on_phase_complete:
                await _invoke_checkpoint_callback(
                    on_phase_complete,
                    phase_name,
                    _snapshot_refs(),
                    set(completed),
                )

        await _run_phase(
            "static",
            lambda: static_cls(
                self.config.crawler,
                self.config.auth,
                allow_private_ips=self.config.scope.allow_private_ips,
                rate_limiter=self.rate_limiter,
                **self._collector_body_sink_kwargs(),
            ),
        )

        if self.config.crawler.use_headless:
            try:
                await _run_phase(
                    "headless",
                    lambda: headless_cls(
                        self.config.crawler,
                        self.config.auth,
                        allow_private_ips=self.config.scope.allow_private_ips,
                        rate_limiter=self.rate_limiter,
                        **self._collector_body_sink_kwargs(),
                    ),
                )
            except Exception as e:
                if phase_callback_failure is not None:
                    if e is phase_callback_failure:
                        raise
                    raise phase_callback_failure from e
                msg = str(e)
                self._incomplete_crawl_phases.setdefault(url, set()).add("headless")
                self._note_runtime_observation_state("partial")
                retryable = not (
                    "Executable doesn't exist" in msg or "playwright install" in msg
                )
                self._add_completeness_issue(
                    code="headless_crawl_failed",
                    stage=PipelineStage.CRAWL.value,
                    message="Headless crawl phase did not complete",
                    retryable=retryable,
                    affected_count=1,
                )
                if "Executable doesn't exist" in msg or "playwright install" in msg:
                    logger.warning(
                        "headless_browser_not_installed",
                        hint="run 'playwright install chromium' (see docs if behind a "
                             "TLS-intercepting proxy), or re-run with --no-headless",
                    )
                else:
                    logger.warning("headless_error", error=msg)
                latest_state = latest_collector_states.get("headless")
                if (
                    schedule.has_unpublished_events
                    and latest_state is not None
                    and on_page_complete is not None
                ):
                    schedule.mark_forced()
                    self._merge_runtime_checkpoint_evidence(latest_state)
                    await _invoke_checkpoint_callback(
                        on_page_complete,
                        "headless",
                        _snapshot_refs(),
                        set(completed),
                        dict(latest_state or {}),
                    )
                else:
                    await _force_ref_checkpoint("headless")

        await _run_phase(
            "manifest",
            lambda: ManifestCollector(
                self.config.crawler,
                self.config.auth,
                allow_private_ips=self.config.scope.allow_private_ips,
                rate_limiter=self.rate_limiter,
            ),
        )

        return list(raw_refs) if defer_coalescing else _snapshot_refs()

    async def _stage_download(
        self,
        js_refs: list[JSReference],
        existing_assets: list[JSAsset] | None = None,
        completed_urls: set[str] | None = None,
    ) -> list[JSAsset]:
        """Download JS files with rate limiting and concurrency control."""
        # One resource/body variant consumes the global budget once. Discovery paths remain
        # attached as provenance without collapsing distinct bodies observed at the same URL.
        js_refs[:] = self._coalesce_js_refs(js_refs)
        # Enforce max_js_files limit
        max_files = self.config.crawler.max_js_files
        if len(js_refs) > max_files:
            # DQ-I01: when the cap truncates, keep every fetched external/network ref ahead of the
            # extra in-page inline (#__bi_inline) refs, so inline capture can never DISPLACE a
            # previously-kept external asset (INV-01). Stable sort preserves order within each group.
            ordered_refs = sorted(
                js_refs,
                key=lambda r: (
                    self._ref_variant_identity(r)[0] == "inline",
                    r.url,
                    r.initiator,
                    r.load_context,
                    r.method.value,
                ),
            )
            logger.warning(
                "js_refs_limited",
                total=len(ordered_refs),
                limit=max_files,
            )
            self._add_completeness_issue(
                code="max_js_files_reached",
                stage=PipelineStage.DOWNLOAD.value,
                message=f"JavaScript reference limit ({max_files}) truncated the download set",
                affected_count=len(ordered_refs) - max_files,
                details={"limit": max_files, "discovered": len(ordered_refs)},
            )
            js_refs[:] = ordered_refs[:max_files]

        self.progress.start_stage(PipelineStage.DOWNLOAD, len(js_refs))

        assets: list[JSAsset] = list(existing_assets or [])
        durable_asset_hashes = {
            asset.content_hash
            for asset in assets
            if asset.content_hash
        }
        completion_tokens = set(completed_urls or ())
        completed, legacy_completed_urls = (
            self._split_download_completion_tokens(completion_tokens)
        )
        resource_ref_counts: dict[str, int] = {}
        for ref in js_refs:
            resource_identity = self.dedup.resource_url_identity(ref.url)
            resource_ref_counts[resource_identity] = (
                resource_ref_counts.get(resource_identity, 0) + 1
            )

        def asset_matches_ref(asset: JSAsset, ref: JSReference) -> bool:
            variant_kind, content_digest = self._ref_variant_identity(ref)
            if variant_kind != "bodyless":
                return bool(
                    asset.content_hash
                    and asset.content_hash == content_digest
                )
            resource_identity = self.dedup.resource_url_identity(ref.url)
            if resource_ref_counts.get(resource_identity) != 1:
                return False
            asset_resources = {
                self.dedup.resource_url_identity(asset.url),
                *(
                    self.dedup.resource_url_identity(item.url)
                    for item in asset.provenance
                ),
            }
            return resource_identity in asset_resources

        for asset in assets:
            if asset.content_hash:
                self.dedup.add_content(asset.content_hash, asset.url)
            matching_refs = [
                ref
                for ref in js_refs
                if asset_matches_ref(asset, ref)
            ]
            for ref in matching_refs:
                self._merge_asset_provenance(
                    asset,
                    JSAsset(
                        url=ref.url,
                        initiator=ref.initiator,
                        load_context=ref.load_context,
                        load_method=ref.method,
                        provenance=self._provenance_entries_from_ref(ref),
                    ),
                )
                completed.add(self._download_ref_identity(ref))

        for ref in js_refs:
            resource_identity = self.dedup.resource_url_identity(ref.url)
            if (
                resource_ref_counts.get(resource_identity) == 1
                and ref.url in legacy_completed_urls
            ):
                completed.add(self._download_ref_identity(ref))

        def ref_is_completed(ref: JSReference) -> bool:
            return self._download_ref_identity(ref) in completed

        # Create shared HTTP client for all downloads
        self._download_client = httpx.AsyncClient(
            headers={"User-Agent": self.config.crawler.user_agent},
            timeout=self.config.crawler.request_timeout,
            follow_redirects=False,
            max_redirects=self.config.crawler.max_redirects,
            transport=build_pinned_transport(
                allow_private_ips=self.config.scope.allow_private_ips,
                max_connections=self.config.crawler.max_concurrent,
            ),
            trust_env=False,
        )

        tasks: list[
            asyncio.Task[tuple[JSReference, JSAsset | None, bool]]
        ] = []
        invalidated_descriptors: set[tuple[str, int]] = set()
        reference_body_failures = 0
        try:
            # Semaphore to limit concurrent downloads (prevents task flooding)
            # max(1, ...): max_concurrent=0 would make Semaphore(0) block every download
            # forever (silent whole-scan hang, zero findings).
            download_semaphore = asyncio.Semaphore(max(1, self.config.crawler.max_concurrent))

            async def invalidate_body_failure(
                ref: JSReference,
                integrity_error: Exception | None,
            ) -> None:
                nonlocal reference_body_failures
                descriptor_identity = (
                    self._reference_body_descriptor_identity(ref)
                )
                async with self._checkpoint_lock:
                    if (
                        descriptor_identity is not None
                        and descriptor_identity in invalidated_descriptors
                    ):
                        return
                    failed_refs = await self._invalidate_active_reference_body(
                        ref=ref,
                        js_refs=js_refs,
                        integrity_error=integrity_error,
                    )
                    for failed_ref in failed_refs:
                        failed_descriptor = (
                            self._reference_body_descriptor_identity(
                                failed_ref
                            )
                        )
                        if failed_descriptor is not None:
                            invalidated_descriptors.add(failed_descriptor)
                        completed.discard(
                            self._download_ref_identity(failed_ref)
                        )
                    reference_body_failures += len(failed_refs)

            async def download_one(ref: JSReference) -> tuple[JSReference, JSAsset | None, bool]:
                # Returns (ref, asset, terminal). `terminal` marks whether this ref is DONE for
                # resume: True on success or a PERMANENT skip (SSRF / too-large), False on a
                # TRANSIENT failure (5xx / 429 / network) so --resume retries it instead of silently
                # dropping the asset and every finding it would have produced.
                # DQ-I01: inline <script> content is already in-page first-party JS -- there is no URL
                # to fetch, so synthesize the asset directly, bypassing the SSRF check, HTTP GET,
                # rate limiter and download semaphore. Terminal (never needs a resume retry).
                if ref.body_ref is not None:
                    async with download_semaphore:
                        try:
                            asset = await self._build_spooled_asset(ref)
                            self.progress.update(1)
                            return ref, asset, True
                        except _ReferenceBodyUnavailable:
                            self.progress.update(0, failed=1)
                            await invalidate_body_failure(ref, None)
                            return ref, None, False
                        except (InvalidTag, ValueError) as integrity_error:
                            raise _ReferenceBodyIntegrityFailure(
                                ref,
                                integrity_error,
                            ) from None
                if ref.inline_content is not None:
                    try:
                        asset = self._build_inline_asset(ref)
                        self.progress.update(1)
                        return ref, asset, True
                    except Exception as exc:
                        logger.warning("inline_asset_build_failed", url=ref.url[:100], error=str(exc))
                        self.progress.update(0, failed=1)
                        return ref, None, True
                if ref.captured_content is not None:
                    try:
                        asset = await self._build_captured_asset(ref)
                        self.progress.update(1)
                        return ref, asset, True
                    except Exception as exc:
                        logger.warning("captured_asset_build_failed", url=ref.url[:100], error=str(exc))
                        self.progress.update(0, failed=1)
                        return ref, None, True
                async with download_semaphore:
                    attempts = max(0, self.config.crawler.max_retries) + 1
                    for attempt in range(attempts):
                        try:
                            await self.rate_limiter.acquire(ref.url)
                            downloaded_asset = await self._download_js(ref)
                            if downloaded_asset:
                                await self.rate_limiter.record_success(ref.url)
                                self.progress.update(1)
                            else:
                                self.progress.update(0, failed=1)
                                self._add_completeness_issue(
                                    code="download_policy_skip",
                                    stage=PipelineStage.DOWNLOAD.value,
                                    message="A JavaScript asset was skipped by download policy",
                                    affected_count=1,
                                )
                            return ref, downloaded_asset, True
                        except httpx.HTTPStatusError as exc:
                            status = exc.response.status_code
                            transient = status >= 500 or status == 429
                            await self.rate_limiter.record_error(ref.url, status)
                            if not transient:
                                self.progress.update(0, failed=1)
                                self._add_completeness_issue(
                                    code="download_http_rejected",
                                    stage=PipelineStage.DOWNLOAD.value,
                                    message=f"JavaScript asset returned HTTP {status}",
                                    affected_count=1,
                                    details={"status": status},
                                )
                                return ref, None, True
                            if attempt + 1 < attempts:
                                await asyncio.sleep(self.config.crawler.retry_delay)
                                continue
                            self.progress.update(0, failed=1)
                            self._add_completeness_issue(
                                code="download_transient_failure",
                                stage=PipelineStage.DOWNLOAD.value,
                                message=f"JavaScript asset remained unavailable after {attempts} attempts",
                                retryable=True,
                                affected_count=1,
                                details={"status": status, "attempts": attempts},
                            )
                            return ref, None, False
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            if attempt + 1 < attempts:
                                await asyncio.sleep(self.config.crawler.retry_delay)
                                continue
                            self.progress.update(0, failed=1)
                            self._add_completeness_issue(
                                code="download_transient_failure",
                                stage=PipelineStage.DOWNLOAD.value,
                                message=f"JavaScript asset remained unavailable after {attempts} attempts",
                                retryable=True,
                                affected_count=1,
                                details={"attempts": attempts},
                            )
                            return ref, None, False

                    return ref, None, False

            refs_to_download = [
                ref
                for ref in js_refs
                if not ref_is_completed(ref)
            ]
            restored_count = len(js_refs) - len(refs_to_download)
            if restored_count:
                self.progress.update(restored_count)
            schedule = DurableCheckpointSchedule(
                observed_count=restored_count,
                durable_count=restored_count,
            )
            checkpoint_enabled = self._finding_store is not None
            completed_attempts = 0

            task_limit = max(1, self.config.crawler.max_concurrent)
            for offset in range(0, len(refs_to_download), task_limit):
                tasks = [
                    asyncio.create_task(download_one(ref))
                    for ref in refs_to_download[offset:offset + task_limit]
                ]
                for task in asyncio.as_completed(tasks):
                    try:
                        completed_ref, result, terminal = await task
                        if isinstance(result, JSAsset):
                            # Check for content dedup
                            if self.dedup.add_content(
                                result.content_hash,
                                result.url,
                            ):
                                assets.append(result)
                                persistence_result = await self._persist_asset(
                                    result
                                )
                                if persistence_result is not False:
                                    durable_asset_hashes.add(
                                        result.content_hash
                                    )
                                else:
                                    terminal = False
                            else:
                                existing = next(
                                    (
                                        asset
                                        for asset in assets
                                        if asset.content_hash
                                        == result.content_hash
                                    ),
                                    None,
                                )
                                if existing is not None:
                                    self._merge_asset_provenance(
                                        existing,
                                        result,
                                    )
                                    persistence_result = (
                                        await self._persist_asset(existing)
                                    )
                                    if persistence_result is not False:
                                        durable_asset_hashes.add(
                                            existing.content_hash
                                        )
                                    else:
                                        terminal = False
                                else:
                                    assets.append(result)
                                    persistence_result = (
                                        await self._persist_asset(result)
                                    )
                                    if persistence_result is not False:
                                        durable_asset_hashes.add(
                                            result.content_hash
                                        )
                                    else:
                                        terminal = False
                    except _ReferenceBodyIntegrityFailure as failure:
                        await invalidate_body_failure(
                            failure.ref,
                            failure.error,
                        )
                        raise failure.error from None
                    except asyncio.CancelledError:
                        raise
                    except (KeyboardInterrupt, SystemExit):
                        # BaseException below would otherwise swallow Ctrl+C, leaving
                        # the download loop running instead of aborting.
                        raise
                    except BaseException:
                        raise

                    descriptor_identity = (
                        self._reference_body_descriptor_identity(
                            completed_ref
                        )
                    )
                    if descriptor_identity in invalidated_descriptors:
                        continue

                    # Only durable success or a permanent no-artifact outcome owns a completion
                    # marker. Transient and persistence failures remain replayable.
                    if terminal:
                        completed.add(
                            self._download_ref_identity(completed_ref)
                        )

                    completed_attempts += 1
                    is_terminal_attempt = (
                        completed_attempts == len(refs_to_download)
                    )
                    if is_terminal_attempt:
                        expected_ref_keys = {
                            self._download_ref_identity(ref)
                            for ref in js_refs
                        }
                        if (
                            reference_body_failures == 0
                            and expected_ref_keys.issubset(completed)
                        ):
                            self._retry_barriers.discard(
                                PipelineStage.CRAWL.value
                            )
                            self._resolve_restored_retryable_stage(
                                PipelineStage.DOWNLOAD.value
                            )
                        else:
                            self._retry_barriers.add(
                                PipelineStage.CRAWL.value
                            )

                    if checkpoint_enabled:
                        publication_due = schedule.observe()
                    else:
                        publication_due = False
                    if checkpoint_enabled and (
                        publication_due or is_terminal_attempt
                    ):
                        checkpoint_assets = sorted(
                            (
                                asset
                                for asset in assets
                                if asset.content_hash
                                in durable_asset_hashes
                            ),
                            key=lambda asset: (
                                asset.url,
                                asset.content_hash,
                                asset.id,
                            ),
                        )
                        await self._store_checkpoint(
                            (
                                PipelineStage.DOWNLOAD
                                if is_terminal_attempt
                                else PipelineStage.CRAWL
                            ),
                            self._seed_urls,
                            js_refs=js_refs,
                            assets=checkpoint_assets,
                            stage_state=self._download_ref_stage_state(
                                completed
                            ),
                        )
                        schedule.acknowledge()
                tasks = []
                await asyncio.sleep(0)

        except BaseException:
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            raise
        finally:
            # A normal exit also awaits every owned child. This prevents an early iterator error or
            # cancellation from leaving network tasks alive against a closing client.
            pending = [task for task in tasks if not task.done()]
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            await self._download_client.aclose()
            self._download_client = None

        self._download_stage_state = self._download_ref_stage_state(completed)
        expected_ref_keys = {
            self._download_ref_identity(ref)
            for ref in js_refs
        }
        if (
            reference_body_failures == 0
            and expected_ref_keys.issubset(completed)
        ):
            self._retry_barriers.discard(PipelineStage.CRAWL.value)
            self._resolve_restored_retryable_stage(
                PipelineStage.DOWNLOAD.value
            )
        else:
            self._retry_barriers.add(PipelineStage.CRAWL.value)
        if self._finding_store is not None and not refs_to_download:
            await self._store_checkpoint(
                PipelineStage.DOWNLOAD,
                self._seed_urls,
                js_refs=js_refs,
                assets=sorted(
                    (
                        asset
                        for asset in assets
                        if asset.content_hash in durable_asset_hashes
                    ),
                    key=lambda asset: (
                        asset.url,
                        asset.content_hash,
                        asset.id,
                    ),
                ),
                stage_state=self._download_stage_state,
            )
        self.progress.complete_stage()
        assets.sort(key=lambda asset: (asset.url, asset.content_hash, asset.id))
        self._assets = assets
        logger.info("download_complete", assets=len(assets))

        return assets

    async def _build_spooled_asset(self, ref: JSReference) -> JSAsset:
        """Resolve one exact descriptor without falling back to an unauthenticated request."""
        descriptor = ref.body_ref
        if descriptor is None:
            raise ValueError("spooled asset builder requires a body descriptor")
        if self._artifact_store is None:
            raise _ReferenceBodyUnavailable(ref.url)
        content = await self._artifact_store.get_js_exact(
            descriptor.sha256,
            descriptor.plaintext_size,
        )
        if content is None:
            raise _ReferenceBodyUnavailable(ref.url)
        if descriptor.kind == "inline_utf8":
            return self._build_inline_asset(ref, content=content)
        return await self._build_captured_asset(ref, content=content)

    def _build_inline_asset(
        self,
        ref: JSReference,
        *,
        content: bytes | None = None,
    ) -> JSAsset:
        """Synthesize a JSAsset from an inline <script> body (DQ-I01). No network: the content is
        already in-page first-party JS, so SSRF/HTTP/rate-limit are correctly bypassed."""
        if content is None:
            content = (ref.inline_content or "").encode("utf-8")
        asset = JSAsset(
            url=ref.url,
            content=content,
            size=len(content),
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
            is_first_party=self.scope.is_first_party(ref.url),
            status_code=200,
            provenance=self._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset

    async def _build_captured_asset(
        self,
        ref: JSReference,
        *,
        content: bytes | None = None,
    ) -> JSAsset:
        """Build an asset from the browser response body without credential-unsafe refetching."""
        if content is None:
            content = ref.captured_content or b""
        if len(content) > self.config.crawler.max_file_size:
            raise ValueError("captured JavaScript body exceeds max_file_size")
        safe_headers = {
            name.lower(): value
            for name, value in ref.headers.items()
            if name.lower() in {"content-type", "content-length", "cache-control", "etag", "last-modified"}
        }
        content = await asyncio.to_thread(
            self._sanitize_html_document_for_analysis,
            content,
            safe_headers.get("content-type", ""),
        )
        asset = JSAsset(
            url=ref.url,
            content=content,
            size=len(content),
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
            is_first_party=self.scope.is_first_party(ref.url),
            headers=safe_headers,
            status_code=ref.captured_status_code,
            etag=safe_headers.get("etag"),
            last_modified=safe_headers.get("last-modified"),
            provenance=self._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset

    @staticmethod
    def _provenance_from_ref(ref: JSReference) -> AssetProvenance:
        return AssetProvenance(
            url=ref.url,
            initiator=ref.initiator,
            load_context=ref.load_context,
            method=ref.method,
        )

    def _provenance_entries_from_ref(self, ref: JSReference) -> list[AssetProvenance]:
        entries = list(ref.provenance) + [self._provenance_from_ref(ref)]
        unique = {
            (item.url, item.initiator, item.load_context, item.method.value): item
            for item in entries
        }
        return [unique[key] for key in sorted(unique)]

    @staticmethod
    def _ref_variant_identity(ref: JSReference) -> tuple[str, str]:
        if ref.body_ref is not None:
            kind = (
                "captured"
                if ref.body_ref.kind == "captured_bytes"
                else "inline"
            )
            return kind, ref.body_ref.sha256
        if ref.captured_content is not None:
            return "captured", hashlib.sha256(ref.captured_content).hexdigest()
        if ref.inline_content is not None:
            return "inline", hashlib.sha256(
                ref.inline_content.encode("utf-8")
            ).hexdigest()
        return "bodyless", ""

    def _download_ref_identity(self, ref: JSReference) -> str:
        resource_identity = self.dedup.resource_url_identity(ref.url)
        variant_kind, content_digest = self._ref_variant_identity(ref)
        payload = json.dumps(
            [resource_identity, variant_kind, content_digest],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return "v1:" + hashlib.sha256(
            b"bundleInspector:download-reference:v1\0" + payload
        ).hexdigest()

    @staticmethod
    def _is_download_ref_identity(value: object) -> bool:
        if not isinstance(value, str) or len(value) != 67 or not value.startswith("v1:"):
            return False
        return all(character in "0123456789abcdef" for character in value[3:])

    @classmethod
    def _download_completion_tokens_from_state(
        cls,
        state: dict[str, Any] | None,
    ) -> set[str]:
        """Restore versioned reference work, falling back only to legacy URL markers."""
        raw_state = state or {}
        version = raw_state.get(_DOWNLOAD_REF_KEYS_VERSION_STATE_KEY)
        raw_ref_keys = raw_state.get(_DOWNLOAD_REF_KEYS_STATE_KEY)
        if (
            isinstance(version, int)
            and not isinstance(version, bool)
            and version == _DOWNLOAD_REF_KEYS_VERSION
            and isinstance(raw_ref_keys, list)
        ):
            return {
                value
                for value in raw_ref_keys
                if cls._is_download_ref_identity(value)
            }
        raw_urls = raw_state.get("download_complete_urls")
        if not isinstance(raw_urls, list):
            return set()
        return {
            value
            for value in raw_urls
            if isinstance(value, str)
        }

    @classmethod
    def _split_download_completion_tokens(
        cls,
        values: set[str],
    ) -> tuple[set[str], set[str]]:
        ref_keys: set[str] = set()
        legacy_urls: set[str] = set()
        for value in values:
            if cls._is_download_ref_identity(value):
                ref_keys.add(value)
            else:
                legacy_urls.add(value)
        return ref_keys, legacy_urls

    @staticmethod
    def _download_ref_stage_state(
        completed_ref_keys: set[str],
    ) -> dict[str, Any]:
        return {
            _DOWNLOAD_REF_KEYS_VERSION_STATE_KEY: _DOWNLOAD_REF_KEYS_VERSION,
            _DOWNLOAD_REF_KEYS_STATE_KEY: sorted(completed_ref_keys),
        }

    def _coalesce_js_refs(self, refs: list[JSReference]) -> list[JSReference]:
        grouped: dict[str, list[JSReference]] = {}
        for ref in refs:
            resource_identity = self.dedup.resource_url_identity(ref.url)
            grouped.setdefault(resource_identity, []).append(ref)

        coalesced: list[JSReference] = []
        variant_rank = {"captured": 0, "inline": 1, "bodyless": 2}
        for resource_identity in sorted(grouped):
            variants: dict[tuple[str, str], list[JSReference]] = {}
            bodyless: list[JSReference] = []
            for ref in grouped[resource_identity]:
                variant_identity = self._ref_variant_identity(ref)
                if variant_identity[0] == "bodyless":
                    bodyless.append(ref)
                else:
                    variants.setdefault(variant_identity, []).append(ref)

            if len(variants) == 1:
                only_variant = next(iter(variants.values()))
                only_variant.extend(bodyless)
            elif bodyless:
                variants[("bodyless", "")] = bodyless

            for variant_identity in sorted(
                variants,
                key=lambda identity: (
                    variant_rank[identity[0]],
                    identity[1],
                ),
            ):
                group = variants[variant_identity]
                canonical = min(
                    group,
                    key=lambda ref: (
                        variant_rank[self._ref_variant_identity(ref)[0]],
                        ref.url,
                        ref.initiator,
                        ref.load_context,
                        ref.method.value,
                    ),
                ).model_copy(deep=True)
                paths: list[AssetProvenance] = []
                for ref in group:
                    paths.extend(self._provenance_entries_from_ref(ref))
                unique = {
                    (
                        item.url,
                        item.initiator,
                        item.load_context,
                        item.method.value,
                    ): item
                    for item in paths
                }
                canonical.provenance = [unique[key] for key in sorted(unique)]
                primary = canonical.provenance[0]
                canonical.initiator = primary.initiator
                canonical.load_context = primary.load_context
                canonical.method = primary.method
                coalesced.append(canonical)
        return coalesced

    def _merge_asset_provenance(self, existing: JSAsset, incoming: JSAsset) -> None:
        provenance = list(existing.provenance)
        provenance.append(AssetProvenance(
            url=existing.url,
            initiator=existing.initiator,
            load_context=existing.load_context,
            method=existing.load_method,
        ))
        provenance.extend(incoming.provenance)
        provenance.append(AssetProvenance(
            url=incoming.url,
            initiator=incoming.initiator,
            load_context=incoming.load_context,
            method=incoming.load_method,
        ))
        unique = {
            (item.url, item.initiator, item.load_context, item.method.value): item
            for item in provenance
        }
        existing.provenance = [unique[key] for key in sorted(unique)]
        # Both asset URLs are post-redirect response URLs. Keep a deterministic final URL as the
        # parsing base; discovery aliases remain provenance and must never overwrite it.
        existing.url = min(existing.url, incoming.url)
        canonical = min(
            (item for item in existing.provenance if item.url == existing.url),
            key=lambda item: (item.initiator, item.load_context, item.method.value),
            default=existing.provenance[0],
        )
        existing.initiator = canonical.initiator
        existing.load_context = canonical.load_context
        existing.load_method = canonical.method
        existing.is_first_party = self.scope.is_first_party(existing.url)

    # Markup attributes that hold a URL/path and, when a JS-ref URL mistakenly returns an HTML
    # document, get mis-detected as API endpoints. They carry URLs/paths, NEVER secrets, so stripping
    # only these removes the endpoint FP without dropping any known-provider secret (INV-02).
    _HTML_URL_ATTRS = ("href", "action", "src", "formaction")

    @staticmethod
    def _url_value_bears_secret(value: str) -> bool:
        """True if a markup URL-attribute value itself carries a known-provider or generic secret --
        e.g. a Google key in `<script src="...?key=AIza...">`, or a Slack/Discord webhook URL in an
        href/action/src. Public provider identifiers such as Firebase/Auth0 hosts are deliberately
        excluded. A secret-bearing attribute must NOT be stripped by the HTML sanitizer, because
        doing so would hard-drop a secret the pre-batch wholesale scan reported (INV-02). Reuses the
        SecretDetector's own compiled patterns (single source of truth), so the guard tracks exactly
        what the detector would report."""
        if not value:
            return False
        from bundleInspector.rules.detectors.secrets import SecretDetector
        for pattern, _type, _sev, required in SecretDetector._COMPILED_SECRET_PATTERNS:
            # Keep the detector's required-literal prefilter (do NOT discard it) -- a cheap `in` skip
            # that avoids running a regex whose mandatory literal is absent. Every provider pattern's
            # quantifiers are upper-bounded (the formerly-unbounded provider patterns were bounded
            # at the source), so this scan is linear -- no length gate is
            # needed and none is applied (an earlier len>512 gate wrongly dropped a >512-char
            # amqp/rabbitmq database_url secret, which is anchorless yet length-bounded).
            if required is not None and required not in value:
                continue
            if pattern.search(value):
                return True
        for pattern, *_ in SecretDetector._COMPILED_GENERIC_PATTERNS:
            if pattern.search(value):
                return True
        return False

    @staticmethod
    def _sanitize_html_document_for_analysis(content: bytes, content_type: str) -> bytes:
        """DQ-I05: a <script src>/JS-ref URL that returns an HTML document (auth wall / login / error
        page served 200) must not have its markup URL attributes (href/action/src/formaction) analyzed
        as API endpoints. Sniff the BODY (never the content-type: JS mislabeled text/html/text/plain
        must NOT be touched -- real JS never leads with an HTML document marker) and, when it IS an
        HTML document, strip only those URL-bearing attributes, KEEPING every other byte -- inline
        <script> JS, <script type=application/json> hydration islands (__NEXT_DATA__), meta/data
        attributes and text -- so any embedded known-provider secret is still scanned (INV-02) and
        real inline-script endpoints survive (INV-01). A URL attribute whose VALUE itself bears a
        secret (a Google key `...?key=AIza...`, a Slack/Discord webhook) is KEPT (INV-02 > the
        endpoint FP for that rare secret-bearing URL). Only benign endpoint-FP URL values go."""
        try:
            prefix = content[:512].decode("utf-8", errors="replace").lstrip("\ufeff \t\r\n").lower()
        except Exception:
            return content
        if not prefix.startswith(("<!doctype html", "<html", "<head", "<body")):
            return content
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(content, "lxml")
            stripped = False
            for tag in soup.find_all(True):
                for attr in Orchestrator._HTML_URL_ATTRS:
                    if not tag.has_attr(attr):
                        continue
                    raw = tag.get(attr)
                    val = " ".join(raw) if isinstance(raw, list) else (raw or "")
                    if Orchestrator._url_value_bears_secret(val):
                        continue  # keep a secret-bearing URL attribute (INV-02)
                    del tag[attr]
                    stripped = True
            if not stripped:
                return content
            return str(soup).encode("utf-8")
        except Exception:
            return content

    async def _download_js(self, ref: JSReference) -> JSAsset | None:
        """Download a JS file with per-hop SSRF validation and origin-bound credentials."""
        try:
            client = self._download_client
            if not client:
                raise RuntimeError("Download client not initialized")
            current_url = ref.url
            redirect_count = 0
            response_headers: dict[str, str] = {}
            response_status = 0

            while True:
                if not self.scope.is_allowed(current_url):
                    logger.warning(
                        "scope_blocked",
                        url=current_url[:100],
                        reason="redirect target is outside scope",
                    )
                    return None
                is_safe, reason = is_url_safe(
                    current_url,
                    False,
                    self.config.scope.allow_private_ips,
                )
                if not is_safe:
                    logger.warning(
                        "ssrf_blocked",
                        url=current_url[:100],
                        reason=reason,
                        hint=ssrf_block_hint(reason),
                    )
                    return None

                if redirect_count:
                    await self.rate_limiter.acquire(current_url)
                request_headers = self._origin_bound_auth_headers(current_url)
                stream_context = (
                    client.stream("GET", current_url, headers=request_headers)
                    if request_headers
                    else client.stream("GET", current_url)
                )
                async with stream_context as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not self.config.crawler.follow_redirects or not location:
                            logger.warning("redirect_not_followed", url=current_url[:100])
                            return None
                        if redirect_count >= self.config.crawler.max_redirects:
                            logger.warning("redirect_limit_reached", url=current_url[:100])
                            return None
                        try:
                            current_url = urljoin(current_url, location)
                        except (TypeError, ValueError):
                            logger.warning("redirect_malformed", url=current_url[:100])
                            return None
                        redirect_count += 1
                        continue

                    response.raise_for_status()
                    content_length = response.headers.get("content-length")
                    if content_length:
                        try:
                            if int(content_length) > self.config.crawler.max_file_size:
                                logger.warning(
                                    "file_too_large",
                                    url=current_url[:100],
                                    limit_bytes=self.config.crawler.max_file_size,
                                    hint="raise crawler.max_file_size in --config to scan this asset",
                                )
                                return None
                        except ValueError:
                            pass

                    chunks: list[bytes] = []
                    downloaded = 0
                    if hasattr(response, "aiter_bytes"):
                        async for chunk in response.aiter_bytes():
                            downloaded += len(chunk)
                            if downloaded > self.config.crawler.max_file_size:
                                logger.warning(
                                    "file_too_large",
                                    url=current_url[:100],
                                    limit_bytes=self.config.crawler.max_file_size,
                                    hint="raise crawler.max_file_size in --config to scan this asset",
                                )
                                return None
                            chunks.append(chunk)
                    else:
                        chunk = await response.aread()
                        if len(chunk) > self.config.crawler.max_file_size:
                            return None
                        chunks.append(chunk)
                    content = b"".join(chunks)
                    response_status = response.status_code
                    # Persist only analysis-relevant, non-credential response headers.
                    safe_header_names = {
                        "content-type",
                        "content-length",
                        "cache-control",
                        "etag",
                        "last-modified",
                    }
                    response_headers = {
                        name.lower(): value
                        for name, value in response.headers.items()
                        if name.lower() in safe_header_names
                    }
                    break

            # DQ-I05: if a JS-reference URL actually returned an HTML document (auth wall / login /
            # error page served with 200), strip its URL-bearing markup attributes (href/action/src)
            # before analysis so they are not mis-detected as API endpoints -- while KEEPING all
            # other content so embedded secrets (inline JS, __NEXT_DATA__ JSON, meta/data attrs) are
            # still scanned (INV-02). The helper body-sniffs and no-ops on real JS (even when
            # mislabeled text/html). The size LIMIT above applies to the full downloaded bytes.
            # Run off the event loop (like the SSRF check / beautify): BeautifulSoup parsing of a
            # large HTML body + the secret-guard regex scan must not block the whole crawl.
            content = await asyncio.to_thread(
                self._sanitize_html_document_for_analysis,
                content, response_headers.get("content-type", ""),
            )

            asset = JSAsset(
                url=current_url,
                content=content,
                size=len(content),
                initiator=ref.initiator,
                load_context=ref.load_context,
                load_method=ref.method,
                is_first_party=self.scope.is_first_party(current_url),
                headers=response_headers,
                status_code=response_status,
                etag=response_headers.get("etag"),
                last_modified=response_headers.get("last-modified"),
                provenance=self._provenance_entries_from_ref(ref),
            )
            asset.compute_hash()

            return asset

        except httpx.HTTPStatusError:
            raise  # Let download_one handle rate-limit logic
        except Exception as e:
            # A network error (timeout / connection reset / DNS blip) is TRANSIENT -- re-raise so
            # download_one marks the URL non-terminal and --resume retries it, rather than treating
            # None (a permanent policy skip) and this case identically and permanently skipping it.
            logger.debug("download_error", url=ref.url[:100], error=str(e))
            raise

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int] | None:
        return normalized_origin(url)

    def _origin_bound_auth_headers(self, request_url: str) -> dict[str, str]:
        """Return credentials only for an exact configured seed origin.

        Every custom auth header is treated as sensitive. A redirect to another host, scheme, or
        port therefore receives neither custom headers nor the configured cookie jar.
        """
        allowed_origins = {item for item in (self._origin(url) for url in self._seed_urls) if item}
        return origin_bound_auth_headers(
            request_url,
            allowed_origins,
            self.config.auth.get_auth_headers(),
            self.config.auth.cookies,
        )

    async def _stage_normalize(
        self,
        assets: list[JSAsset],
        processed_hashes: set[str] | None = None,
    ) -> None:
        """Normalize JS content."""
        self.progress.start_stage(PipelineStage.NORMALIZE, len(assets))
        processed = set(processed_hashes or [])
        asset_hashes = {
            asset.content_hash
            for asset in assets
            if asset.content_hash
        }
        processed.intersection_update(asset_hashes)
        restored_count = sum(
            1 for asset in assets if asset.content_hash in processed
        )
        schedule = DurableCheckpointSchedule(
            observed_count=restored_count,
            durable_count=restored_count,
        )
        checkpoint_enabled = self._finding_store is not None
        pending_attempts = len(assets) - restored_count
        completed_attempts = 0

        sourcemap_resolver = SourceMapResolver(
            timeout=self.config.crawler.request_timeout,
            allow_private_ips=self.config.scope.allow_private_ips,
            rate_limiter=self.rate_limiter,
            headers_for_url=self._origin_bound_auth_headers,
            is_allowed=self.scope.is_allowed,
            max_retries=self.config.crawler.max_retries,
            retry_delay=self.config.crawler.retry_delay,
        )
        await sourcemap_resolver.setup()

        try:
            total_assets = len(assets)
            for index, asset in enumerate(assets, 1):
                if asset.content_hash in processed:
                    self.progress.set_detail(
                        self._format_normalize_detail(index, total_assets, asset.url, "skipped")
                    )
                    self.progress.update(1)
                    continue
                retryable_normalization_failure = False
                # Beautify
                original_hash = asset.content_hash or self.dedup.compute_hash(asset.content)
                content = decode_js_bytes(asset.content)
                skip_reason = self._beautify_skip_reason(asset.content)
                if skip_reason:
                    skip_detail = self._format_normalize_detail(
                        index,
                        total_assets,
                        asset.url,
                        f"beautify skipped ({skip_reason})",
                    )
                    self.progress.set_detail(skip_detail)
                    logger.info(
                        "beautify_skipped",
                        url=asset.url[:160],
                        size_bytes=len(asset.content),
                        max_bytes=self.config.parser.beautify_max_bytes,
                        reason=skip_reason,
                    )
                    result = self._identity_normalization_result(content)
                else:
                    beautify_detail = self._format_normalize_detail(
                        index,
                        total_assets,
                        asset.url,
                        "beautify",
                    )
                    self.progress.set_detail(beautify_detail)
                    result = await self._await_with_stage_heartbeat(
                        asyncio.to_thread(self.beautifier.beautify, content),
                        stage=PipelineStage.NORMALIZE,
                        detail=beautify_detail,
                        heartbeat_event="normalize_heartbeat",
                        log_fields={
                            "url": asset.url[:160],
                            "operation": "beautify",
                        },
                    )

                if result.success:
                    # Store beautified content for use in parse/analyze stages
                    normalized_content = result.content.encode("utf-8")
                    asset.content = normalized_content
                    content = result.content
                    asset.size = len(normalized_content)
                    asset.content_hash = original_hash
                    asset.normalized_hash = self.dedup.compute_hash(
                        normalized_content
                    )

                self._line_mappers[original_hash] = result.line_mapper

                # Resolve sourcemap
                if self.config.parser.resolve_sourcemaps:
                    sourcemap_detail = self._format_normalize_detail(
                        index,
                        total_assets,
                        asset.url,
                        "sourcemap check",
                    )
                    self.progress.set_detail(sourcemap_detail)
                    resolution_bases = sorted({
                        asset.url,
                        *(entry.url for entry in asset.provenance if entry.url),
                    })
                    if len(resolution_bases) > _MAX_SOURCEMAP_PROVENANCE_BASES:
                        self._add_completeness_issue(
                            code="sourcemap_provenance_bases_truncated",
                            stage=PipelineStage.NORMALIZE.value,
                            message="Source-map resolution exceeded its provenance-base budget",
                            affected_count=(
                                len(resolution_bases) - _MAX_SOURCEMAP_PROVENANCE_BASES
                            ),
                            details={
                                "base_count": len(resolution_bases),
                                "base_cap": _MAX_SOURCEMAP_PROVENANCE_BASES,
                            },
                        )
                        resolution_bases = resolution_bases[:_MAX_SOURCEMAP_PROVENANCE_BASES]
                    resolved_maps: list[SourceMapInfo] = []
                    resolution_failures = []
                    for resolution_base in resolution_bases:
                        candidate_map = await self._await_with_stage_heartbeat(
                            sourcemap_resolver.resolve(content, resolution_base),
                            stage=PipelineStage.NORMALIZE,
                            detail=sourcemap_detail,
                            heartbeat_event="normalize_heartbeat",
                            log_fields={
                                "url": resolution_base[:160],
                                "operation": "sourcemap_check",
                            },
                        )
                        if candidate_map is not None:
                            resolved_maps.append(candidate_map)
                        elif sourcemap_resolver.last_diagnostic.status == "failed":
                            resolution_failures.append(sourcemap_resolver.last_diagnostic)
                    sourcemap = min(
                        resolved_maps,
                        key=lambda item: (
                            item.url or "",
                            hashlib.sha256((item.content or "").encode()).hexdigest(),
                        ),
                        default=None,
                    )
                    if sourcemap is not None:
                        supplemental: dict[str, str] = {}
                        supplemental_bytes = 0
                        supplemental_skipped = 0
                        for candidate_map in resolved_maps:
                            if candidate_map is sourcemap:
                                continue
                            for source_path, source_content in sourcemap_resolver.get_original_sources(
                                candidate_map
                            ).items():
                                key = source_path
                                existing_content = supplemental.get(key)
                                if existing_content is not None and existing_content != source_content:
                                    digest = hashlib.sha256(
                                        source_content.encode("utf-8", "surrogatepass")
                                    ).hexdigest()[:16]
                                    key = f"{source_path}#bundleinspector-source={digest}"
                                if supplemental.get(key) == source_content:
                                    continue
                                source_bytes = len(source_content.encode("utf-8", "surrogatepass"))
                                if (
                                    supplemental_bytes + source_bytes
                                    > _MAX_SUPPLEMENTAL_SOURCE_BYTES
                                ):
                                    supplemental_skipped += 1
                                    continue
                                supplemental[key] = source_content
                                supplemental_bytes += source_bytes
                        sourcemap.supplemental_sources.update(supplemental)
                        if supplemental_skipped:
                            self._add_completeness_issue(
                                code="sourcemap_supplemental_sources_truncated",
                                stage=PipelineStage.NORMALIZE.value,
                                message="Supplemental source-map content exceeded its byte budget",
                                affected_count=supplemental_skipped,
                                details={
                                    "byte_cap": _MAX_SUPPLEMENTAL_SOURCE_BYTES,
                                    "retained_bytes": supplemental_bytes,
                                },
                            )
                    if sourcemap:
                        self.progress.set_detail(
                            self._format_normalize_detail(
                                index,
                                total_assets,
                                asset.url,
                                "sourcemap found",
                            )
                        )
                        asset.has_sourcemap = True
                        asset.sourcemap_url = sourcemap.url
                        if sourcemap.content:
                            asset.sourcemap_content = sourcemap.content.encode("utf-8")
                            asset.sourcemap_hash = await self._artifact_store.store_sourcemap(
                                asset.sourcemap_content,
                                original_hash,
                            ) if self._artifact_store else None
                        self._sourcemaps[original_hash] = sourcemap
                        if sourcemap.diagnostics:
                            self._add_completeness_issue(
                                code="sourcemap_mapping_truncated",
                                stage=PipelineStage.NORMALIZE.value,
                                message="A source map contained mappings beyond the decode budget",
                                affected_count=1,
                                details={"diagnostics": sorted(set(sourcemap.diagnostics))},
                            )
                        for reason in sorted({
                            diagnostic.reason or "resolution_failed"
                            for diagnostic in resolution_failures
                        }):
                            retryable = reason in {
                                "client_unavailable", "fetch_error", "http_status"
                            }
                            failures = [
                                diagnostic
                                for diagnostic in resolution_failures
                                if (diagnostic.reason or "resolution_failed") == reason
                            ]
                            self._add_completeness_issue(
                                code="sourcemap_provenance_resolution_failed",
                                stage=PipelineStage.NORMALIZE.value,
                                message=(
                                    "A source map could not be resolved from every content "
                                    f"provenance base ({reason})"
                                ),
                                retryable=retryable,
                                affected_count=len(failures),
                                details={
                                    "reason": reason,
                                    "references": sorted({
                                        diagnostic.reference
                                        for diagnostic in failures
                                        if diagnostic.reference
                                    })[:8],
                                },
                            )
                            retryable_normalization_failure = (
                                retryable_normalization_failure or retryable
                            )
                    else:
                        diagnostic = (
                            resolution_failures[0]
                            if resolution_failures
                            else sourcemap_resolver.last_diagnostic
                        )
                        if diagnostic.status == "failed":
                            reason = diagnostic.reason or "resolution_failed"
                            retryable = reason in {
                                "client_unavailable", "fetch_error", "http_status"
                            }
                            details: dict[str, Any] = {
                                "reason": reason,
                                "discovered": diagnostic.discovered,
                            }
                            if diagnostic.reference:
                                details["reference"] = diagnostic.reference
                            if diagnostic.http_status is not None:
                                details["http_status"] = diagnostic.http_status
                            self._add_completeness_issue(
                                code="sourcemap_resolution_failed",
                                stage=PipelineStage.NORMALIZE.value,
                                message=(
                                    "A source map was discovered but could not be resolved "
                                    f"({reason})"
                                ),
                                retryable=retryable,
                                affected_count=1,
                                details=details,
                            )
                            retryable_normalization_failure = retryable
                        self.progress.set_detail(
                            self._format_normalize_detail(
                                index,
                                total_assets,
                                asset.url,
                                (
                                    "sourcemap unresolved"
                                    if diagnostic.status == "failed"
                                    else "no sourcemap"
                                ),
                            )
                        )

                persistence_result = await self._persist_asset(asset)
                self.progress.set_detail(
                    self._format_normalize_detail(index, total_assets, asset.url, "saved")
                )

                if (
                    retryable_normalization_failure
                    or persistence_result is False
                ):
                    self._retry_barriers.add(PipelineStage.DOWNLOAD.value)
                else:
                    processed.add(original_hash)
                completed_attempts += 1
                is_terminal_attempt = completed_attempts == pending_attempts
                if is_terminal_attempt and asset_hashes.issubset(processed):
                    self._retry_barriers.discard(
                        PipelineStage.DOWNLOAD.value
                    )
                    self._resolve_restored_retryable_stage(
                        PipelineStage.NORMALIZE.value
                    )
                if checkpoint_enabled:
                    publication_due = schedule.observe()
                else:
                    publication_due = False
                if checkpoint_enabled and (
                    publication_due or is_terminal_attempt
                ):
                    await self._store_checkpoint(
                        (
                            PipelineStage.NORMALIZE
                            if is_terminal_attempt
                            else PipelineStage.DOWNLOAD
                        ),
                        self._seed_urls,
                        assets=assets,
                        stage_state={
                            "normalize_complete_hashes": sorted(
                                processed
                            ),
                        },
                    )
                    schedule.acknowledge()
                self.progress.update(1)

        finally:
            await sourcemap_resolver.teardown()

        self._normalize_stage_state = {
            "normalize_complete_hashes": sorted(processed),
        }
        if checkpoint_enabled and pending_attempts == 0:
            if asset_hashes.issubset(processed):
                self._retry_barriers.discard(
                    PipelineStage.DOWNLOAD.value
                )
                self._resolve_restored_retryable_stage(
                    PipelineStage.NORMALIZE.value
                )
            await self._store_checkpoint(
                PipelineStage.NORMALIZE,
                self._seed_urls,
                assets=assets,
                stage_state=self._normalize_stage_state,
            )
        self.progress.complete_stage()
        logger.info("normalize_complete")

    def _summarize_asset_url(self, asset_url: str) -> str:
        """Return a compact host/path label for progress output."""
        parsed = urlparse(asset_url)
        host = parsed.netloc
        path = parsed.path or ""
        if host and path:
            label = f"{host}{path}"
        elif host:
            label = host
        elif path:
            label = path
        else:
            label = asset_url

        if len(label) > 90:
            return f"...{label[-87:]}"
        return label

    def _format_normalize_detail(
        self,
        index: int,
        total: int,
        asset_url: str,
        operation: str,
    ) -> str:
        """Build a concise progress detail for normalize-stage asset work."""
        label = self._summarize_asset_url(asset_url)
        return f"{index}/{max(total, 1)} {label} · {operation}"

    def _beautify_skip_reason(self, content: bytes) -> str:
        """Return the configured reason to use identity normalization, if any."""
        if not self.config.parser.beautify:
            return "disabled"
        limit = max(int(self.config.parser.beautify_max_bytes), 0)
        return "size limit" if limit > 0 and len(content) > limit else ""

    def _should_skip_beautify(self, content: bytes) -> bool:
        """Compatibility predicate retained for callers/tests."""
        return bool(self._beautify_skip_reason(content))

    def _identity_normalization_result(self, content: str) -> NormalizationResult:
        """Return a no-op normalization result for already-usable source."""
        from bundleInspector.normalizer.beautify import NormalizationLevel

        return NormalizationResult(
            content=content,
            original_content=content,
            level=NormalizationLevel.NONE,
            line_mapper=LineMapper.identity(content),
            success=True,
            errors=[],
        )

    async def _await_with_stage_heartbeat(
        self,
        awaitable: Coroutine[Any, Any, _T],
        *,
        stage: PipelineStage,
        detail: str,
        heartbeat_event: str,
        log_fields: dict[str, Any] | None = None,
    ) -> _T:
        """Await work while periodically refreshing progress detail for long-running operations."""
        task = asyncio.create_task(awaitable)
        heartbeat_seconds = max(self._normalize_heartbeat_seconds, 0.1)
        started = perf_counter()

        try:
            while True:
                try:
                    return await asyncio.wait_for(asyncio.shield(task), timeout=heartbeat_seconds)
                except asyncio.TimeoutError:
                    elapsed = perf_counter() - started
                    heartbeat_detail = f"{detail} ({elapsed:.0f}s elapsed)"
                    self.progress.set_detail(heartbeat_detail)
                    logger.debug(
                        heartbeat_event,
                        stage=stage.value,
                        elapsed_seconds=round(elapsed, 2),
                        **(log_fields or {}),
                    )
        except BaseException:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            raise

    def _asset_stage_checkpoint_generation(self) -> int:
        """Return a bounded generation token for work dispatched from the current frontier."""
        snapshot = self._checkpoint_snapshot
        if snapshot is None:
            return 0
        return max(0, int(snapshot.created_at.timestamp() * 1_000_000))

    def _build_asset_stage_work_item(
        self,
        asset: JSAsset,
        *,
        stage: AssetStageV2,
        required_passes: tuple[str, ...],
    ) -> AssetStageWorkItemV2:
        content_hash = asset.content_hash or hashlib.sha256(asset.content).hexdigest()
        return build_asset_stage_work_item_v2(
            job_id=self.job_id,
            asset_ref=_opaque_asset_stage_ref(self.job_id, asset.id, content_hash),
            content_ref=f"content-{content_hash}",
            stage=stage,
            attempt=1,
            input_bytes=len(asset.content),
            complexity_estimate=_asset_stage_complexity_estimate(asset.content),
            required_passes=required_passes,
            checkpoint_generation=self._asset_stage_checkpoint_generation(),
            caller_hard_max_seconds=self.config.parser.analysis_worker_timeout,
        )

    def _restored_asset_stage_outcomes(
        self,
        key: str,
        *,
        stage: AssetStageV2,
        items_by_ref: Mapping[str, AssetStageWorkItemV2],
    ) -> dict[str, AssetStageCheckpointProjectionV2]:
        """Rehydrate only closed, current-job scheduler projections for known assets."""
        if self._checkpoint_snapshot is None:
            return {}
        raw_records = self._checkpoint_snapshot.stage_state.get(key, [])
        if not isinstance(raw_records, list):
            return {}
        restored: dict[str, AssetStageCheckpointProjectionV2] = {}
        for raw_record in raw_records:
            try:
                record = AssetStageCheckpointProjectionV2.model_validate(raw_record)
            except (TypeError, ValueError):
                continue
            item = items_by_ref.get(record.asset_ref)
            if (
                item is not None
                and record.job_id == self.job_id
                and record.stage is stage
                and record.content_ref == item.content_ref
                and record.required_passes == item.required_passes
                and record.profile_revision == item.profile_revision
                and record.profile_fingerprint == item.profile_fingerprint
            ):
                restored[record.asset_ref] = record
        return restored

    @staticmethod
    def _asset_stage_state_records(
        records: Mapping[str, AssetStageCheckpointProjectionV2],
    ) -> list[dict[str, Any]]:
        return [
            records[asset_ref].model_dump(mode="json")
            for asset_ref in sorted(records)
        ]

    @staticmethod
    def _asset_stage_soft_records(
        records: Mapping[str, AssetStageWorkItemV2],
    ) -> list[dict[str, Any]]:
        return [
            records[asset_ref].model_dump(mode="json")
            for asset_ref in sorted(records)
        ]

    async def _stage_parse(
        self,
        assets: list[JSAsset],
        processed_hashes: set[str] | None = None,
    ) -> None:
        """Parse JS to AST."""
        self.progress.start_stage(PipelineStage.PARSE, len(assets))
        processed = set(processed_hashes or [])
        asset_hashes = {
            asset.content_hash
            for asset in assets
            if asset.content_hash
        }
        processed.intersection_update(asset_hashes)
        restored_hashes = {
            asset.content_hash
            for asset in assets
            if asset.content_hash in processed
            and asset.content_hash in self._parse_results
        }
        processed.intersection_update(restored_hashes)
        restored_count = len(restored_hashes)
        schedule = DurableCheckpointSchedule(
            observed_count=restored_count,
            durable_count=restored_count,
        )
        checkpoint_enabled = self._finding_store is not None
        pending_attempts = len(assets) - restored_count
        completed_attempts = 0

        if "parse" not in vars(self.parser):
            await self._stage_parse_isolated(
                assets,
                processed=processed,
                restored_hashes=restored_hashes,
                asset_hashes=asset_hashes,
                schedule=schedule,
                checkpoint_enabled=checkpoint_enabled,
            )
            return

        parse_payloads: list[_ParseWorkerPayload] = [
            (
                index,
                asset.content,
                asset.language_hint,
                self.config,
            )
            for index, asset in enumerate(assets)
            if asset.content_hash not in restored_hashes
            and not (
                asset.content_hash in self._resume_missing_ast_hashes
                and not self._asset_parse_source_available(asset)
            )
        ]
        # Instance-level parser overrides are an explicit dependency injection hook used by
        # callers/tests. Production parsers take the isolated typed scheduler path above.
        parse_outcomes: list[_ParseWorkerResult | BaseException] = [
            (
                index,
                self.parser.parse(
                    decode_js_bytes(content),
                    language_hint=language_hint,
                ),
            )
            for index, content, language_hint, _config in parse_payloads
        ]
        outcome_by_index = {
            payload[0]: outcome
            for payload, outcome in zip(parse_payloads, parse_outcomes, strict=True)
        }

        for index, asset in enumerate(assets):
            if asset.content_hash in restored_hashes:
                self.progress.update(1)
                continue
            if (
                asset.content_hash in self._resume_missing_ast_hashes
                and not self._asset_parse_source_available(asset)
            ):
                self._resume_missing_ast_hashes.add(asset.content_hash)
                error = "resume AST and JavaScript source artifacts are unavailable"
                asset.parse_success = False
                asset.ast_hash = None
                if error not in asset.parse_errors:
                    asset.parse_errors.append(error)
                self._retry_barriers.add(PipelineStage.NORMALIZE.value)
                self._add_completeness_issue(
                    code="resume_parse_source_missing",
                    stage=PipelineStage.PARSE.value,
                    message="A resumed asset had neither a usable AST nor source content",
                    retryable=True,
                    affected_count=1,
                )
            else:
                outcome = outcome_by_index[index]
                if isinstance(outcome, BaseException):
                    timed_out = isinstance(outcome, TimeoutError)
                    timeout = self.config.parser.analysis_worker_timeout
                    error = (
                        f"parse timed out after {timeout:.3f}s"
                        if timed_out
                        else f"parse worker failed: {type(outcome).__name__}"
                    )
                    asset.parse_success = False
                    asset.parser_used = None
                    asset.ast_hash = None
                    if error not in asset.parse_errors:
                        asset.parse_errors.append(error)
                    self._retry_barriers.add(PipelineStage.NORMALIZE.value)
                    logger.warning(
                        "asset_parse_worker_failed",
                        url=asset.url[:120],
                        timeout=timed_out,
                        exception_type=type(outcome).__name__,
                    )
                    self._add_completeness_issue(
                        code=("parse_worker_timeout" if timed_out else "parse_worker_failed"),
                        stage=PipelineStage.PARSE.value,
                        message=(
                            "A JavaScript asset was not fully parsed before the worker timeout"
                            if timed_out
                            else "A JavaScript asset was not fully parsed because its worker failed"
                        ),
                        retryable=True,
                        affected_count=1,
                        details={"timeout_seconds": timeout} if timed_out else {},
                    )
                else:
                    result_index, result = outcome
                    if result_index != index:
                        raise RuntimeError("parse worker returned an unexpected asset index")
                    if await self._store_parse_result(asset, result):
                        processed.add(asset.content_hash)

            completed_attempts += 1
            is_terminal_attempt = completed_attempts == pending_attempts
            if is_terminal_attempt and asset_hashes.issubset(processed):
                self._retry_barriers.discard(
                    PipelineStage.NORMALIZE.value
                )
                self._resolve_restored_retryable_stage(
                    PipelineStage.PARSE.value
                )
            if checkpoint_enabled:
                publication_due = schedule.observe()
            else:
                publication_due = False
            if checkpoint_enabled and (
                publication_due or is_terminal_attempt
            ):
                await self._store_checkpoint(
                    (
                        PipelineStage.PARSE
                        if is_terminal_attempt
                        else PipelineStage.NORMALIZE
                    ),
                    self._seed_urls,
                    assets=assets,
                    stage_state={
                        "parse_complete_hashes": sorted(processed),
                    },
                )
                schedule.acknowledge()
            self.progress.update(1)

        self._parse_stage_state = {
            "parse_complete_hashes": sorted(processed),
        }
        if checkpoint_enabled and pending_attempts == 0:
            if asset_hashes.issubset(processed):
                self._retry_barriers.discard(
                    PipelineStage.NORMALIZE.value
                )
                self._resolve_restored_retryable_stage(
                    PipelineStage.PARSE.value
                )
            await self._store_checkpoint(
                PipelineStage.PARSE,
                self._seed_urls,
                assets=assets,
                stage_state=self._parse_stage_state,
            )
        self.progress.complete_stage()
        success_count = sum(1 for a in assets if a.parse_success)
        logger.info("parse_complete", success=success_count, total=len(assets))

    async def _stage_parse_isolated(
        self,
        assets: list[JSAsset],
        *,
        processed: set[str],
        restored_hashes: set[str],
        asset_hashes: set[str],
        schedule: DurableCheckpointSchedule,
        checkpoint_enabled: bool,
    ) -> None:
        """Run production parsing with one disposable supervisor per asset."""
        item_by_index = {
            index: self._build_asset_stage_work_item(
                asset,
                stage=AssetStageV2.PARSE,
                required_passes=("parse",),
            )
            for index, asset in enumerate(assets)
        }
        index_by_ref = {
            item.asset_ref: index for index, item in item_by_index.items()
        }
        restored_outcomes = self._restored_asset_stage_outcomes(
            _PARSE_STAGE_OUTCOMES_KEY,
            stage=AssetStageV2.PARSE,
            items_by_ref={item.asset_ref: item for item in item_by_index.values()},
        )
        outcome_records = {
            asset_ref: record
            for asset_ref, record in restored_outcomes.items()
            if (
                record.terminal_kind is not AssetStageTerminalKindV2.COMPLETED
                or assets[index_by_ref[asset_ref]].content_hash in restored_hashes
            )
        }
        previous_failure_refs = {
            asset_ref
            for asset_ref, record in outcome_records.items()
            if record.terminal_kind is not AssetStageTerminalKindV2.COMPLETED
        }
        soft_records: dict[str, AssetStageWorkItemV2] = {}
        work: list[tuple[AssetStageWorkItemV2, _ParseWorkerPayload]] = []

        for index, asset in enumerate(assets):
            item = item_by_index[index]
            if asset.content_hash in restored_hashes:
                self.progress.update(1)
                continue
            if item.asset_ref in previous_failure_refs:
                asset.parse_success = False
                asset.parser_used = None
                asset.ast_hash = None
                previous_error = "isolated parse previously reached a non-retryable terminal outcome"
                if previous_error not in asset.parse_errors:
                    asset.parse_errors.append(previous_error)
                self.progress.update(1)
                continue
            if (
                asset.content_hash in self._resume_missing_ast_hashes
                and not self._asset_parse_source_available(asset)
            ):
                error = "resume AST and JavaScript source artifacts are unavailable"
                asset.parse_success = False
                asset.ast_hash = None
                if error not in asset.parse_errors:
                    asset.parse_errors.append(error)
                self._retry_barriers.add(PipelineStage.NORMALIZE.value)
                self._add_completeness_issue(
                    code="resume_parse_source_missing",
                    stage=PipelineStage.PARSE.value,
                    message="A resumed asset had neither a usable AST nor source content",
                    retryable=True,
                    affected_count=1,
                )
                self.progress.update(1)
                continue
            work.append(
                (
                    item,
                    (index, asset.content, asset.language_hint, self.config),
                )
            )

        terminal_count = len(assets) - len(work)
        schedule.observed_count = terminal_count
        schedule.durable_count = min(schedule.durable_count, terminal_count)
        callback_lock = asyncio.Lock()

        def stage_state() -> dict[str, Any]:
            return {
                "parse_complete_hashes": sorted(processed),
                _PARSE_STAGE_OUTCOMES_KEY: self._asset_stage_state_records(
                    outcome_records
                ),
                _PARSE_STAGE_SOFT_FRONTIER_KEY: self._asset_stage_soft_records(
                    soft_records
                ),
            }

        async def store_frontier(stage: PipelineStage) -> None:
            if not checkpoint_enabled:
                return
            await self._store_checkpoint(
                stage,
                self._seed_urls,
                assets=assets,
                stage_state=stage_state(),
            )
            if schedule.has_unpublished_progress:
                schedule.acknowledge()

        async def on_soft_deadline(item: AssetStageWorkItemV2) -> None:
            async with callback_lock:
                soft_records[item.asset_ref] = item
                await store_frontier(PipelineStage.NORMALIZE)

        async def on_terminal(outcome: AssetStageTerminalOutcomeV2) -> None:
            nonlocal terminal_count
            async with callback_lock:
                index = index_by_ref[outcome.item.asset_ref]
                asset = assets[index]
                projection = outcome.checkpoint
                terminal_kind = outcome.terminal_kind
                failure_kind = outcome.failure_kind
                result: ParseResult | None = None
                if terminal_kind is AssetStageTerminalKindV2.COMPLETED:
                    try:
                        result_index, candidate = outcome.result
                        if result_index != index or not isinstance(candidate, ParseResult):
                            raise ValueError("parse worker result binding mismatch")
                        result = candidate
                    except (TypeError, ValueError):
                        terminal_kind = AssetStageTerminalKindV2.TASK_FAILED
                        failure_kind = AssetStageFailureKindV2.TASK_EXCEPTION
                if result is not None and (not result.success or not result.ast):
                    terminal_kind = AssetStageTerminalKindV2.TASK_FAILED
                    failure_kind = AssetStageFailureKindV2.TASK_EXCEPTION

                if terminal_kind is not outcome.terminal_kind:
                    projection = projection.model_copy(
                        update={
                            "completed_passes": (),
                            "pending_passes": projection.required_passes,
                            "terminal_kind": terminal_kind,
                            "failure_kind": failure_kind,
                        }
                    )
                outcome_records[outcome.item.asset_ref] = projection

                if result is not None:
                    if await self._store_parse_result(
                        asset,
                        result,
                        retry_failed_parse=False,
                    ):
                        processed.add(asset.content_hash)
                else:
                    timed_out = terminal_kind is AssetStageTerminalKindV2.HARD_TIMEOUT
                    error = (
                        f"parse timed out after {outcome.item.hard_deadline:.3f}s"
                        if timed_out
                        else "parse worker reached a non-retryable terminal failure"
                    )
                    asset.parse_success = False
                    asset.parser_used = None
                    asset.ast_hash = None
                    if error not in asset.parse_errors:
                        asset.parse_errors.append(error)
                    logger.warning(
                        "asset_parse_worker_failed",
                        asset_ref=outcome.item.asset_ref,
                        timeout=timed_out,
                        failure_kind=failure_kind.value,
                    )
                    self._add_completeness_issue(
                        code=("parse_worker_timeout" if timed_out else "parse_worker_failed"),
                        stage=PipelineStage.PARSE.value,
                        message=(
                            "A JavaScript asset was not fully parsed before its isolated hard deadline"
                            if timed_out
                            else "A JavaScript asset was not fully parsed because its isolated worker failed"
                        ),
                        retryable=False,
                        affected_count=1,
                        details={
                            "hard_deadline_seconds": outcome.item.hard_deadline,
                            "profile_revision": outcome.item.profile_revision,
                            "failure_kind": failure_kind.value,
                        },
                    )

                terminal_count += 1
                publication_due = schedule.observe() if checkpoint_enabled else False
                is_terminal_attempt = terminal_count == len(assets)
                if is_terminal_attempt and asset_hashes.issubset(processed):
                    self._retry_barriers.discard(PipelineStage.NORMALIZE.value)
                    self._resolve_restored_retryable_stage(PipelineStage.PARSE.value)
                if (
                    is_terminal_attempt
                    or publication_due
                    or terminal_kind is not AssetStageTerminalKindV2.COMPLETED
                ):
                    await store_frontier(
                        PipelineStage.PARSE
                        if is_terminal_attempt
                        else PipelineStage.NORMALIZE
                    )
                self.progress.update(1)

        await run_isolated_asset_stage_work(
            _parse_asset_task,
            work,
            max_concurrency=_parallel_workers(),
            supervisor_startup_timeout=self.config.parser.analysis_worker_timeout,
            initializer=_init_parse_worker,
            initargs=(self.config,),
            on_soft_deadline=on_soft_deadline,
            on_terminal=on_terminal,
        )

        self._parse_stage_state = stage_state()
        if checkpoint_enabled and not work:
            if asset_hashes.issubset(processed):
                self._retry_barriers.discard(PipelineStage.NORMALIZE.value)
                self._resolve_restored_retryable_stage(PipelineStage.PARSE.value)
            await self._store_checkpoint(
                PipelineStage.PARSE,
                self._seed_urls,
                assets=assets,
                stage_state=self._parse_stage_state,
            )
        self.progress.complete_stage()
        success_count = sum(1 for asset in assets if asset.parse_success)
        logger.info("parse_complete", success=success_count, total=len(assets), isolated=True)

    @staticmethod
    def _asset_parse_source_available(asset: JSAsset) -> bool:
        """Require the exact normalized source view claimed by resumed asset metadata."""
        expected_hash = asset.normalized_hash or asset.content_hash
        if not expected_hash:
            return True
        return hashlib.sha256(asset.content).hexdigest() == expected_hash

    async def _expand_dependency_frontier(
        self,
        js_refs: list[JSReference],
        assets: list[JSAsset],
    ) -> tuple[list[JSReference], list[JSAsset]]:
        """Resolve parsed module imports until no new in-scope URL remains or the global cap fires."""
        known_urls = {ref.url for ref in js_refs}
        max_files = self.config.crawler.max_js_files
        iterations = 0

        while True:
            candidate_paths: dict[str, dict[tuple[str, str, str, str], AssetProvenance]] = {}
            for asset in sorted(assets, key=lambda item: (item.url, item.content_hash)):
                parse_result = self._parse_results.get(asset.content_hash)
                if not parse_result or not parse_result.ast:
                    continue
                try:
                    ir = self.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
                except Exception as exc:
                    self._add_completeness_issue(
                        code="dependency_frontier_ir_failed",
                        stage=PipelineStage.PARSE.value,
                        message="An asset could not contribute imports to the dependency frontier",
                        affected_count=1,
                        details={"error": type(exc).__name__},
                    )
                    continue
                resolution_bases = sorted({
                    asset.url,
                    *(entry.url for entry in asset.provenance if entry.url),
                })
                for declaration in ir.imports:
                    source = declaration.source.strip()
                    if not source or source.startswith(("data:", "blob:", "node:")):
                        continue
                    if not source.startswith((".", "/", "http://", "https://")):
                        continue
                    for base_url in resolution_bases:
                        resolved = urljoin(base_url, source)
                        if resolved in known_urls or not self.scope.is_allowed(resolved):
                            continue
                        path = AssetProvenance(
                            url=resolved,
                            initiator=base_url,
                            load_context=asset.load_context or base_url,
                            method=LoadMethod.DYNAMIC_IMPORT,
                        )
                        key = (path.url, path.initiator, path.load_context, path.method.value)
                        candidate_paths.setdefault(resolved, {})[key] = path

            ordered: list[JSReference] = []
            for resolved in sorted(candidate_paths):
                provenance = [
                    candidate_paths[resolved][key]
                    for key in sorted(candidate_paths[resolved])
                ]
                primary = provenance[0]
                ordered.append(JSReference(
                    url=resolved,
                    initiator=primary.initiator,
                    load_context=primary.load_context,
                    method=primary.method,
                    provenance=provenance,
                ))
            if not ordered:
                break
            remaining = max(0, max_files - len(known_urls))
            if len(ordered) > remaining:
                self._add_completeness_issue(
                    code="dependency_frontier_truncated",
                    stage=PipelineStage.DOWNLOAD.value,
                    message="The global JavaScript cap truncated parsed dependency expansion",
                    affected_count=len(ordered) - remaining,
                    details={"limit": max_files, "discovered": len(known_urls) + len(ordered)},
                )
                ordered = ordered[:remaining]
            if not ordered:
                break

            js_refs.extend(ordered)
            known_urls.update(ref.url for ref in ordered)
            previous_hashes = {asset.content_hash for asset in assets}
            completed_download_refs = self._download_completion_tokens_from_state(
                self._download_stage_state
            )
            assets = await self._stage_download(
                js_refs,
                assets,
                completed_download_refs,
            )
            new_assets = [asset for asset in assets if asset.content_hash not in previous_hashes]
            if new_assets:
                await self._stage_normalize(new_assets)
                await self._stage_parse(new_assets)
            await self._store_checkpoint(
                PipelineStage.PARSE,
                self._seed_urls,
                js_refs=js_refs,
                assets=assets,
                stage_state={
                    "dependency_frontier_iterations": iterations + 1,
                    "dependency_frontier_urls": sorted(known_urls),
                },
            )
            iterations += 1
            if iterations > max_files:
                self._add_completeness_issue(
                    code="dependency_frontier_guard",
                    stage=PipelineStage.PARSE.value,
                    message="Dependency expansion stopped at its deterministic iteration guard",
                    affected_count=1,
                )
                break

        return js_refs, assets

    async def _store_parse_result(
        self,
        asset: JSAsset,
        result: ParseResult,
        *,
        retry_failed_parse: bool = True,
    ) -> bool:
        """Record a parse result and return whether AST plus metadata are durable."""
        asset.parse_success = result.success
        asset.parser_used = result.parser_used
        asset.parse_errors = result.errors
        if not result.success or result.partial:
            self._add_completeness_issue(
                code="parse_incomplete",
                stage=PipelineStage.PARSE.value,
                message="A JavaScript asset could not be fully parsed",
                affected_count=1,
                details={"partial": bool(result.partial)},
            )

        if result.success and result.ast:
            candidate_ast_hash = self.dedup.compute_hash(
                json.dumps(result.ast, separators=(",", ":"), sort_keys=True).encode()
            )[:16]
            # Store parse result for reuse in analyze stage
            self._parse_results[asset.content_hash] = result
            ast_persistence = await self._persist_ast(
                asset.content_hash,
                result.ast,
            )
            if ast_persistence is False:
                asset.ast_hash = None
                return False
            asset.ast_hash = candidate_ast_hash
            metadata_persistence = await self._persist_asset_metadata(asset)
            if metadata_persistence is False:
                asset.ast_hash = None
                return False
            if asset.content_hash in self._resume_missing_ast_hashes:
                self._resume_rebuilt_ast_hashes.add(asset.content_hash)
            return True

        # A failed parse must never be checkpointed as completed. Resume from the normalized
        # source and retry it rather than reusing a false-complete empty analysis.
        if retry_failed_parse:
            self._retry_barriers.add(PipelineStage.NORMALIZE.value)
        asset.ast_hash = None
        return False

    def _retain_semantic_sarg(self, materialization: SargMaterialization) -> None:
        source_hash = materialization.source_file_hash
        if source_hash in self._semantic_sarg_conflicts:
            return
        existing = self._semantic_sarg_materializations.get(source_hash)
        if existing is not None and existing != materialization:
            self._semantic_sarg_materializations.pop(source_hash, None)
            self._semantic_sarg_conflicts.add(source_hash)
            logger.warning(
                "semantic_sarg_source_conflict",
                source_hash_prefix=source_hash[:12],
            )
            return
        self._semantic_sarg_materializations[source_hash] = materialization

    def _http_authority_is_enabled(self) -> bool:
        return self._storage_owned is True and isinstance(self._finding_store, FindingStore)

    def _checkpoint_http_resolution_is_terminal(
        self,
        checkpoint: PipelineCheckpoint,
    ) -> bool:
        if not self._http_authority_is_enabled():
            return True
        marker = (checkpoint.stage_state or {}).get(_HTTP_AUTHORITY_RESOLUTION_KEY)
        return (
            type(marker) is dict
            and marker.get("state") in {"complete", "incomplete"}
            and type(marker.get("ledger")) is dict
        )

    def _prepare_http_authority_analysis(self, processed: set[str]) -> bytes | None:
        self._http_authority_wiring_active = False
        self._http_authority_binding_key = None
        self._http_authority_records.clear()
        self._http_authority_record_conflict = False
        self._http_authority_output_capped = False
        self._http_suppression_ledger = None
        if not self._http_authority_is_enabled():
            return None
        self._http_authority_wiring_active = True
        assert self._finding_store is not None
        binding_key = self._finding_store.http_authority_binding_key(create=True)
        self._http_authority_binding_key = binding_key
        checkpoint = self._checkpoint_snapshot
        raw_records = (
            (checkpoint.stage_state or {}).get(_HTTP_AUTHORITY_RECORDS_KEY, [])
            if checkpoint is not None
            else []
        )
        if type(raw_records) is not list:
            self._http_authority_record_conflict = True
            return binding_key
        encoded_bytes = 0
        try:
            for raw_record in raw_records:
                record = HttpBoundAssetAuthorityInputV1.from_checkpoint_payload(raw_record)
                if record.analysis_file_hash not in processed:
                    continue
                if record.analysis_file_hash in self._http_authority_records:
                    raise ValueError("duplicate_http_authority_checkpoint_record")
                encoded_bytes += len(record.encoded_envelope)
                if encoded_bytes > MAX_HTTP_RESOLUTION_ENVELOPE_BYTES:
                    self._http_authority_output_capped = True
                    self._http_authority_records.clear()
                    return binding_key
                self._http_authority_records[record.analysis_file_hash] = record
        except (TypeError, UnicodeError, ValueError):
            self._http_authority_record_conflict = True
            self._http_authority_records.clear()
        return binding_key

    def _retain_http_authority_record(
        self,
        analysis_file_hash: str,
        worker_record: object,
    ) -> None:
        if self._http_authority_binding_key is None:
            return
        try:
            if type(worker_record) is not dict:
                raise TypeError("http_authority_worker_record_must_be_object")
            record = HttpBoundAssetAuthorityInputV1.from_checkpoint_payload(
                {"analysis_file_hash": analysis_file_hash, **worker_record}
            )
            if analysis_file_hash in self._http_authority_records:
                raise ValueError("duplicate_http_authority_worker_record")
            encoded_bytes = sum(
                len(item.encoded_envelope) for item in self._http_authority_records.values()
            ) + len(record.encoded_envelope)
            if encoded_bytes > MAX_HTTP_RESOLUTION_ENVELOPE_BYTES:
                self._http_authority_output_capped = True
                self._http_authority_records.clear()
                return
            self._http_authority_records[analysis_file_hash] = record
        except (TypeError, UnicodeError, ValueError):
            self._http_authority_record_conflict = True
            self._http_authority_records.clear()

    def _http_authority_stage_state(self) -> dict[str, object]:
        if not self._http_authority_wiring_active:
            return {}
        return {
            _HTTP_AUTHORITY_RECORDS_KEY: [
                self._http_authority_records[analysis_hash].checkpoint_payload()
                for analysis_hash in sorted(self._http_authority_records)
            ],
            _HTTP_AUTHORITY_INPUT_STATE_KEY: {
                "conflict": self._http_authority_record_conflict,
                "output_capped": self._http_authority_output_capped,
                "record_count": len(self._http_authority_records),
            },
            _HTTP_AUTHORITY_RESOLUTION_KEY: {"state": "pending"},
        }

    async def _finalize_http_authority_analysis(
        self,
        assets: list[JSAsset],
        findings: list[Finding],
        stage_state: dict[str, Any],
    ) -> list[Finding]:
        if not self._http_authority_wiring_active:
            self._analyze_stage_state = dict(stage_state)
            if self._finding_store is not None:
                await self._store_checkpoint(
                    PipelineStage.ANALYZE,
                    self._seed_urls,
                    assets=assets,
                    findings=findings,
                    stage_state=stage_state,
                )
            return list(findings)
        authority_state = self._http_authority_stage_state()
        if self._http_authority_binding_key is None:
            authority_state[_HTTP_AUTHORITY_RESOLUTION_KEY] = {"state": "not_enabled"}
            resolved_findings = list(findings)
        else:
            request = HttpCrossAssetResolutionRequestV1(
                findings=tuple(findings),
                expected_analysis_file_hashes=tuple(
                    sorted(asset.content_hash for asset in assets if asset.content_hash)
                ),
                authorities=tuple(
                    self._http_authority_records[analysis_hash]
                    for analysis_hash in sorted(self._http_authority_records)
                ),
                authority_binding_key=self._http_authority_binding_key,
            )
            resolution = resolve_authenticated_http_cross_asset(request)
            self._http_suppression_ledger = resolution.ledger
            resolved_findings = list(resolution.findings)
            authority_state[_HTTP_AUTHORITY_RESOLUTION_KEY] = {
                "ledger": resolution.ledger.checkpoint_payload(),
                "state": resolution.ledger.status.value,
            }
        final_state = {**stage_state, **authority_state}
        self._analyze_stage_state = final_state
        if self._finding_store is not None:
            await self._store_checkpoint(
                PipelineStage.ANALYZE,
                self._seed_urls,
                assets=assets,
                findings=resolved_findings,
                stage_state=final_state,
            )
        return resolved_findings

    async def _stage_analyze_isolated(
        self,
        assets: list[JSAsset],
        *,
        findings: list[Finding],
        processed: set[str],
        unavailable_resume_hashes: set[str],
        workers: int,
        required_passes: tuple[str, ...],
    ) -> list[Finding]:
        """Run production analysis with isolated cancellation and durable sibling folds."""
        asset_hashes = {asset.content_hash for asset in assets if asset.content_hash}
        processed.intersection_update(asset_hashes)
        item_by_index = {
            index: self._build_asset_stage_work_item(
                asset,
                stage=AssetStageV2.ANALYZE,
                required_passes=required_passes,
            )
            for index, asset in enumerate(assets)
        }
        index_by_ref = {
            item.asset_ref: index for index, item in item_by_index.items()
        }
        restored_outcomes = self._restored_asset_stage_outcomes(
            _ANALYZE_STAGE_OUTCOMES_KEY,
            stage=AssetStageV2.ANALYZE,
            items_by_ref={item.asset_ref: item for item in item_by_index.values()},
        )
        outcome_records = {
            asset_ref: record
            for asset_ref, record in restored_outcomes.items()
            if (
                record.terminal_kind is not AssetStageTerminalKindV2.COMPLETED
                or assets[index_by_ref[asset_ref]].content_hash in processed
            )
        }
        previous_failure_refs = {
            asset_ref
            for asset_ref, record in outcome_records.items()
            if record.terminal_kind is not AssetStageTerminalKindV2.COMPLETED
        }
        soft_records: dict[str, AssetStageWorkItemV2] = {}
        findings_by_index: dict[int, list[Finding]] = {}
        work: list[tuple[AssetStageWorkItemV2, tuple[Any, ...]]] = []

        for index, asset in enumerate(assets):
            item = item_by_index[index]
            if (
                asset.content_hash in processed
                or asset.content_hash in unavailable_resume_hashes
                or item.asset_ref in previous_failure_refs
            ):
                if item.asset_ref in previous_failure_refs:
                    asset.parse_success = False
                    previous_error = (
                        "isolated analysis previously reached a non-retryable terminal outcome"
                    )
                    if previous_error not in asset.parse_errors:
                        asset.parse_errors.append(previous_error)
                self.progress.update(1)
                continue
            worker_payload: tuple[Any, ...] = (
                index,
                asset,
                self._line_mappers.get(asset.content_hash),
                self._sourcemaps.get(asset.content_hash),
                self.config,
            )
            if self._http_authority_binding_key is not None:
                worker_payload = (
                    *worker_payload,
                    None,
                    None,
                    None,
                    self._http_authority_binding_key,
                )
            work.append((item, worker_payload))

        checkpoint_enabled = self._finding_store is not None
        terminal_count = len(assets) - len(work)
        schedule = DurableCheckpointSchedule(
            observed_count=terminal_count,
            durable_count=sum(
                1 for asset in assets if asset.content_hash in processed
            ),
        )
        callback_lock = asyncio.Lock()

        def current_findings() -> list[Finding]:
            return [
                *findings,
                *(
                    finding
                    for index in sorted(findings_by_index)
                    for finding in findings_by_index[index]
                ),
            ]

        def stage_state() -> dict[str, Any]:
            return {
                "analyze_complete_hashes": sorted(processed),
                _ANALYZE_STAGE_OUTCOMES_KEY: self._asset_stage_state_records(
                    outcome_records
                ),
                _ANALYZE_STAGE_SOFT_FRONTIER_KEY: self._asset_stage_soft_records(
                    soft_records
                ),
                **self._http_authority_stage_state(),
            }

        async def store_frontier(stage: PipelineStage) -> None:
            if not checkpoint_enabled:
                return
            await self._store_checkpoint(
                stage,
                self._seed_urls,
                assets=assets,
                findings=current_findings(),
                stage_state=stage_state(),
            )
            if schedule.has_unpublished_progress:
                schedule.acknowledge()

        async def on_soft_deadline(item: AssetStageWorkItemV2) -> None:
            async with callback_lock:
                soft_records[item.asset_ref] = item
                await store_frontier(PipelineStage.PARSE)

        async def on_terminal(outcome: AssetStageTerminalOutcomeV2) -> None:
            nonlocal terminal_count
            async with callback_lock:
                index = index_by_ref[outcome.item.asset_ref]
                asset = assets[index]
                projection = outcome.checkpoint
                terminal_kind = outcome.terminal_kind
                failure_kind = outcome.failure_kind
                result: _AssetAnalysisResult | None = None
                if terminal_kind is AssetStageTerminalKindV2.COMPLETED:
                    try:
                        candidate = _coerce_asset_analysis_result(outcome.result)
                        if candidate[0] != index:
                            raise ValueError("analysis worker result binding mismatch")
                        result = candidate
                    except (TypeError, ValueError):
                        terminal_kind = AssetStageTerminalKindV2.TASK_FAILED
                        failure_kind = AssetStageFailureKindV2.TASK_EXCEPTION
                if result is not None and not result[1]:
                    terminal_kind = AssetStageTerminalKindV2.TASK_FAILED
                    failure_kind = AssetStageFailureKindV2.TASK_EXCEPTION

                if terminal_kind is not outcome.terminal_kind:
                    projection = projection.model_copy(
                        update={
                            "completed_passes": (),
                            "pending_passes": projection.required_passes,
                            "terminal_kind": terminal_kind,
                            "failure_kind": failure_kind,
                        }
                    )
                outcome_records[outcome.item.asset_ref] = projection

                if result is None:
                    timed_out = terminal_kind is AssetStageTerminalKindV2.HARD_TIMEOUT
                    asset.parse_success = False
                    asset.parser_used = None
                    failure_summary = (
                        "analysis timed out"
                        if timed_out
                        else "isolated analysis worker failed"
                    )
                    if failure_summary not in asset.parse_errors:
                        asset.parse_errors.append(failure_summary)
                    logger.warning(
                        "analysis_worker_failed",
                        asset_ref=outcome.item.asset_ref,
                        timeout=timed_out,
                        failure_kind=failure_kind.value,
                    )
                    if timed_out:
                        self._add_completeness_issue(
                            code=(
                                "parallel_worker_timeout"
                                if workers > 1
                                else "asset_analysis_timeout"
                            ),
                            stage=PipelineStage.ANALYZE.value,
                            message="Asset analysis exceeded its isolated hard deadline",
                            retryable=False,
                            affected_count=1,
                            details={
                                "hard_deadline_seconds": outcome.item.hard_deadline,
                                "profile_revision": outcome.item.profile_revision,
                                "failure_kind": failure_kind.value,
                            },
                        )
                    self._add_completeness_issue(
                        code="asset_analysis_failed",
                        stage=PipelineStage.ANALYZE.value,
                        message="A JavaScript asset failed during isolated analysis",
                        retryable=False,
                        affected_count=1,
                        details={"failure_kind": failure_kind.value},
                    )
                else:
                    (
                        _result_index,
                        parse_success,
                        parse_errors,
                        ast_hash,
                        parser_used,
                        worker_findings,
                        incomplete_events,
                        canary_telemetry,
                        semantic_sarg_materializations,
                        http_authority_record,
                    ) = result
                    asset.parse_success = parse_success
                    asset.parser_used = parser_used
                    asset.parse_errors = parse_errors
                    if ast_hash:
                        asset.ast_hash = ast_hash
                    findings_by_index[index] = list(worker_findings)
                    self._promote_analysis_events(incomplete_events)
                    if canary_telemetry:
                        logger.info(
                            "secret_suppression_canary_evaluated",
                            **canary_telemetry,
                        )
                    for materialization in semantic_sarg_materializations:
                        self._retain_semantic_sarg(materialization)
                    if http_authority_record is not None:
                        self._retain_http_authority_record(
                            asset.content_hash,
                            http_authority_record,
                        )
                    if parse_success:
                        processed.add(asset.content_hash)
                    else:
                        self._add_completeness_issue(
                            code="asset_analysis_failed",
                            stage=PipelineStage.ANALYZE.value,
                            message="A JavaScript asset failed during isolated analysis",
                            retryable=False,
                            affected_count=1,
                            details={"failure_kind": failure_kind.value},
                        )

                if not asset.parse_success or asset.parse_errors:
                    self._add_completeness_issue(
                        code="asset_analysis_incomplete",
                        stage=PipelineStage.ANALYZE.value,
                        message="A JavaScript asset was not fully analyzed",
                        affected_count=1,
                    )

                terminal_count += 1
                publication_due = schedule.observe() if checkpoint_enabled else False
                is_terminal_attempt = terminal_count == len(assets)
                if is_terminal_attempt and asset_hashes.issubset(processed):
                    self._retry_barriers.discard(PipelineStage.NORMALIZE.value)
                    self._resolve_restored_retryable_stage(PipelineStage.ANALYZE.value)
                if not is_terminal_attempt and (
                    publication_due
                    or terminal_kind is not AssetStageTerminalKindV2.COMPLETED
                ):
                    # ANALYZE is promoted only after authenticated cross-asset resolution. A crash
                    # after the final worker therefore resumes from this PARSE frontier instead of
                    # bypassing phase two with unresolved findings.
                    await store_frontier(PipelineStage.PARSE)
                self.progress.update(1)

        await run_isolated_asset_stage_work(
            analyze_asset_task_with_telemetry,
            work,
            max_concurrency=workers,
            supervisor_startup_timeout=self.config.parser.analysis_worker_timeout,
            initializer=init_worker,
            initargs=(self.config,),
            on_soft_deadline=on_soft_deadline,
            on_terminal=on_terminal,
        )

        final_findings = current_findings()
        self._analyze_stage_state = stage_state()
        final_findings = await self._finalize_http_authority_analysis(
            assets,
            final_findings,
            self._analyze_stage_state,
        )
        self._parse_results.clear()
        self.progress.complete_stage()
        self._findings = final_findings
        logger.info(
            "analyze_complete",
            findings=len(final_findings),
            parallel=workers,
            isolated=True,
        )
        return final_findings

    async def _stage_analyze(
        self,
        assets: list[JSAsset],
        existing_findings: list[Finding] | None = None,
        processed_hashes: set[str] | None = None,
    ) -> list[Finding]:
        """Run detection rules."""
        self.progress.start_stage(PipelineStage.ANALYZE, len(assets))
        self._semantic_sarg_materializations.clear()
        self._semantic_sarg_conflicts.clear()

        # Register default rules
        self.rule_engine.register_defaults()

        findings: list[Finding] = list(existing_findings or [])
        processed = set(processed_hashes or [])
        unavailable_resume_hashes = (
            self._resume_missing_ast_hashes - self._resume_rebuilt_ast_hashes
        )

        workers = _parallel_workers()
        to_analyze = [
            asset
            for asset in assets
            if asset.content_hash not in processed
            and asset.content_hash not in unavailable_resume_hashes
        ]
        injected_serial_collaborator = workers == 1 and any(
            method in vars(collaborator)
            for collaborator, methods in (
                (self.parser, ("parse",)),
                (self.ir_builder, ("build",)),
                (self.rule_engine, ("analyze", "register_defaults")),
                (
                    self._analyzer,
                    (
                        "analyze_asset_standalone",
                        "_analyze_virtual_sources",
                        "_annotate_finding_metadata",
                    ),
                ),
            )
            for method in methods
        )
        if injected_serial_collaborator:
            self._http_authority_wiring_active = False
            self._http_authority_binding_key = None
            self._http_authority_records.clear()
            self._http_suppression_ledger = None
        else:
            self._prepare_http_authority_analysis(processed)
        if len(to_analyze) >= 1 and not injected_serial_collaborator:
            required_passes = tuple(
                sorted(
                    {
                        "analyze",
                        *(
                            descriptor.pass_id
                            for descriptor in capture_rule_engine_pass_inventory(
                                self.rule_engine
                            )
                        ),
                    }
                )
            )
            return await self._stage_analyze_isolated(
                assets,
                findings=findings,
                processed=processed,
                unavailable_resume_hashes=unavailable_resume_hashes,
                workers=workers,
                required_passes=required_passes,
            )

        asset_hashes = {
            asset.content_hash
            for asset in assets
            if asset.content_hash
        }
        processed.intersection_update(asset_hashes)
        restored_count = sum(
            1 for asset in assets if asset.content_hash in processed
        )
        schedule = DurableCheckpointSchedule(
            observed_count=restored_count,
            durable_count=restored_count,
        )
        checkpoint_enabled = self._finding_store is not None
        pending_attempts = len(assets) - restored_count
        completed_attempts = 0

        async def checkpoint_completed_attempt() -> None:
            nonlocal completed_attempts
            completed_attempts += 1
            is_terminal_attempt = completed_attempts == pending_attempts
            if is_terminal_attempt and asset_hashes.issubset(processed):
                self._retry_barriers.discard(
                    PipelineStage.NORMALIZE.value
                )
                self._resolve_restored_retryable_stage(
                    PipelineStage.ANALYZE.value
                )
            if checkpoint_enabled:
                publication_due = schedule.observe()
            else:
                publication_due = False
            if checkpoint_enabled and publication_due and not is_terminal_attempt:
                await self._store_checkpoint(
                    PipelineStage.PARSE,
                    self._seed_urls,
                    assets=assets,
                    findings=findings,
                    stage_state={
                        "analyze_complete_hashes": sorted(processed),
                        **self._http_authority_stage_state(),
                    },
                )
                schedule.acknowledge()
            self.progress.update(1)

        for asset in assets:
            if asset.content_hash in processed:
                self.progress.update(1)
                continue
            if not asset.parse_success:
                await checkpoint_completed_attempt()
                continue

            # Reuse parse result from _stage_parse instead of re-parsing
            parse_result = self._parse_results.get(asset.content_hash)
            if not parse_result or not parse_result.ast:
                self._retry_barriers.add(PipelineStage.NORMALIZE.value)
                self._add_completeness_issue(
                    code="analysis_parse_result_missing",
                    stage=PipelineStage.ANALYZE.value,
                    message="An asset had no usable parse result for rule analysis",
                    retryable=True,
                    affected_count=1,
                )
                await checkpoint_completed_attempt()
                continue

            content = decode_js_bytes(asset.content)

            asset_findings: list[Finding] = []
            ir = None
            context: AnalysisContext | None = None
            analysis_succeeded = True
            try:
                # Build IR + run rules. A failure here (e.g. a RecursionError from a deep
                # AST) must not abort the whole scan -- other assets' findings must survive.
                ir = self.ir_builder.build(
                    parse_result.ast,
                    asset.url,
                    asset.content_hash,
                )
                if getattr(ir, "partial", False) and ir.errors:
                    asset.parse_errors = list(asset.parse_errors or []) + [
                        error for error in ir.errors if error not in (asset.parse_errors or [])
                    ]
                    self._promote_analysis_events([_ir_incomplete_event()])
                context = AnalysisContext(
                    file_url=asset.url,
                    file_hash=asset.content_hash,
                    source_content=content,
                    is_first_party=asset.is_first_party,
                )
                asset_findings = self.rule_engine.analyze(ir, context)
                if context.semantic_sarg_materialization is not None:
                    self._retain_semantic_sarg(context.semantic_sarg_materialization)
                self._promote_analysis_events(context.metadata.get("analysis_incomplete", []))
            except Exception as e:
                analysis_succeeded = False
                logger.warning("asset_analyze_error", url=asset.url[:120], error=str(e))
                asset.parse_errors = list(asset.parse_errors or []) + [f"analyze failed: {e}"]
                self._retry_barriers.add(PipelineStage.NORMALIZE.value)
                self._add_completeness_issue(
                    code="asset_analysis_failed",
                    stage=PipelineStage.ANALYZE.value,
                    message="A JavaScript asset failed during rule analysis",
                    retryable=True,
                    affected_count=1,
                )
            if (
                analysis_succeeded
                and ir is not None
                and context is not None
                and self._http_authority_binding_key is not None
            ):
                authority_records: list[dict[str, str]] = []
                try:
                    _append_http_authority_record(
                        authority_records,
                        findings=asset_findings,
                        ir=ir,
                        source_content=content,
                        context=context,
                        authority_binding_key=self._http_authority_binding_key,
                    )
                    if len(authority_records) != 1:
                        raise ValueError("http_authority_record_count_invalid")
                    self._retain_http_authority_record(
                        asset.content_hash,
                        authority_records[0],
                    )
                except Exception:
                    # HTTP authority may reduce only proven false positives. Its failure cannot
                    # discard or downgrade the detector findings already secured for this asset.
                    self._http_authority_record_conflict = True
                    self._http_authority_records.clear()
                    logger.warning(
                        "http_authority_materialization_failed",
                        asset_hash_prefix=asset.content_hash[:12],
                    )
            # Secure findings BEFORE enrichment (matches the parallel/local paths): an
            # annotate/line-map failure must degrade metadata, never discard the findings
            # already produced for this asset.
            findings.extend(asset_findings)
            if ir is not None:
                try:
                    self._annotate_finding_metadata(asset, ir, asset_findings)
                    self._apply_artifact_mappings(asset, asset_findings)
                except Exception as e:
                    logger.warning(
                        "finding_enrichment_error",
                        url=asset.url[:120],
                        exception_type=type(e).__name__,
                    )
                    enrichment_event = _asset_enrichment_event()
                    self._promote_analysis_events([enrichment_event])
                    summary = _virtual_event_summary(enrichment_event)
                    if summary and summary not in asset.parse_errors:
                        asset.parse_errors.append(summary)
            if ir is not None and getattr(ir, "partial", False):
                late_ir_errors = [
                    error
                    for error in (getattr(ir, "errors", ()) or ())
                    if error not in asset.parse_errors
                ]
                if late_ir_errors:
                    asset.parse_errors.extend(late_ir_errors)
                self._promote_analysis_events([_ir_incomplete_event()])
            # DQ-P08: the serial loop inlines analysis and does NOT call analyze_asset_standalone,
            # so it needs its own hook to analyze the sourcemap's sourcesContent as virtual sources
            # (the parallel path gets this inside analyze_asset_standalone). Deduped vs asset_findings.
            virtual_events: list[dict[str, Any]] = []
            virtual_sarg_materializations: list[SargMaterialization] = []
            virtual_findings = self._analyzer._analyze_virtual_sources(
                self._sourcemaps.get(asset.content_hash),
                asset.is_first_party,
                asset_findings,
                incomplete_events=virtual_events,
                semantic_sarg_sink=virtual_sarg_materializations,
            )
            for materialization in virtual_sarg_materializations:
                self._retain_semantic_sarg(materialization)
            self._promote_analysis_events(virtual_events)
            for event in virtual_events:
                summary = _virtual_event_summary(event)
                if summary and summary not in asset.parse_errors:
                    asset.parse_errors.append(summary)
            if virtual_findings:
                findings.extend(virtual_findings)
            if not asset.parse_success or asset.parse_errors:
                self._add_completeness_issue(
                    code="asset_analysis_incomplete",
                    stage=PipelineStage.ANALYZE.value,
                    message="A JavaScript asset was not fully analyzed",
                    affected_count=1,
                )

            if analysis_succeeded:
                processed.add(asset.content_hash)
            await checkpoint_completed_attempt()

        # Free parse results to release memory
        self._parse_results.clear()

        self._analyze_stage_state = {
            "analyze_complete_hashes": sorted(processed),
            **self._http_authority_stage_state(),
        }
        if checkpoint_enabled and pending_attempts == 0:
            if asset_hashes.issubset(processed):
                self._retry_barriers.discard(
                    PipelineStage.NORMALIZE.value
                )
                self._resolve_restored_retryable_stage(
                    PipelineStage.ANALYZE.value
                )
        findings = await self._finalize_http_authority_analysis(
            assets,
            findings,
            self._analyze_stage_state,
        )
        self.progress.complete_stage()
        self._findings = findings
        logger.info("analyze_complete", findings=len(findings))

        return findings

    def _apply_artifact_mappings(
        self,
        asset: JSAsset,
        findings: list[Finding],
    ) -> None:
        """Apply beautify and source map position data to findings."""
        self._apply_mappings(
            findings,
            self._line_mappers.get(asset.content_hash),
            self._sourcemaps.get(asset.content_hash),
        )

    def _apply_mappings(
        self,
        findings: list[Finding],
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
    ) -> None:
        """Delegate to the light AssetAnalyzer (kept for serial path + test callers)."""
        return self._analyzer._apply_mappings(findings, line_mapper, sourcemap)

    def analyze_asset_standalone(
        self,
        asset: JSAsset,
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
    ) -> list[Finding]:
        """Delegate full per-asset analysis to the light AssetAnalyzer."""
        return self._analyzer.analyze_asset_standalone(asset, line_mapper, sourcemap)

    def _annotate_finding_metadata(
        self,
        asset: JSAsset,
        ir: IntermediateRepresentation,
        findings: list[Finding],
    ) -> None:
        """Delegate IR/runtime metadata annotation to the light AssetAnalyzer."""
        return self._analyzer._annotate_finding_metadata(asset, ir, findings)

    async def _stage_correlate(self, findings: list[Finding]) -> CorrelationGraph:
        """Build correlation graph."""
        self.progress.start_stage(PipelineStage.CORRELATE, 1)

        # enh2: flag endpoints declared in JS but never called during the crawl (hidden
        # AJAX-reachable surface). Runs before classify so severity bumps are scored. No-op
        # when no runtime baseline was captured (headless off / nothing observed).
        try:
            from bundleInspector.correlator.dormant import annotate_dormant_endpoints

            # First-party origins: a *relative* declared endpoint resolves against the
            # app's own origin, so it is only "exercised" if that path was observed on a
            # first-party host -- not on some third-party/CDN host that happened to share
            # the path (which would wrongly hide a real same-origin dormant endpoint).
            primary_hosts = {
                origin
                for origin in (
                    canonical_origin_identity(seed_url) for seed_url in self._seed_urls
                )
                if origin is not None
            }
            dormant_n = annotate_dormant_endpoints(
                findings, self._observed_requests, self.config.rules,
                primary_hosts=primary_hosts,
                baseline_complete=self._runtime_observation_state == "collected",
                inconclusive=self._inconclusive_requests,
            )
            if dormant_n:
                logger.info(
                    "dormant_endpoints_flagged",
                    count=dormant_n,
                    observed=len(self._observed_requests),
                )
        except Exception as e:
            logger.warning("dormant_endpoint_error", error=str(e))

        # enh7: surface endpoints the app CALLED at runtime but static analysis missed
        # (complement of dormant). Additive + first-party scoped; no-op without a baseline.
        try:
            from bundleInspector.correlator.runtime_surface import surface_runtime_endpoints

            primary_hosts = {
                origin
                for origin in (
                    canonical_origin_identity(seed_url) for seed_url in self._seed_urls
                )
                if origin is not None
            }
            surfaced_n = surface_runtime_endpoints(
                findings,
                self._observed_requests,
                self._observed_websockets,
                self.config.rules,
                primary_hosts=primary_hosts,
                observed_request_evidence=self._request_evidence,
            )
            if surfaced_n:
                logger.info("runtime_endpoints_surfaced", count=surfaced_n)
        except Exception as e:
            logger.warning("runtime_surface_error", error=str(e))

        graph = self.correlator.correlate(findings)
        correlation_issue = correlation_graph_completeness_issue(graph)
        if correlation_issue is not None:
            self._add_completeness_issue(
                code=correlation_issue.code,
                stage=correlation_issue.stage,
                message=correlation_issue.message,
                retryable=correlation_issue.retryable,
                affected_count=correlation_issue.affected_count,
                details=dict(correlation_issue.details),
            )

        self.progress.update(1)
        self.progress.complete_stage()
        logger.info(
            "correlate_complete",
            edges=len(graph.edges),
            clusters=len(graph.clusters),
        )

        return graph

    async def _stage_classify(
        self,
        findings: list[Finding],
        graph: CorrelationGraph,
    ) -> None:
        """Classify risk levels."""
        self.progress.start_stage(PipelineStage.CLASSIFY, len(findings))

        for finding in findings:
            self.classifier.classify(finding, graph)
            self.progress.update(1)

        self.progress.complete_stage()
        logger.info("classify_complete")

    def _build_terminal_analysis_snapshot(
        self,
        seed_urls: list[str],
        assets: list[JSAsset],
        findings: list[Finding],
        graph: CorrelationGraph,
    ) -> TerminalAnalysisPublicationSnapshotV1:
        """Freeze the exact finalized report inputs without checkpointing source bodies."""

        completeness = self._build_completeness()
        issue_warnings = [issue.message for issue in completeness.issues]
        report = Report(
            job_id=self.job_id,
            seed_urls=seed_urls,
            config=embed_report_resume_signature(
                self.config.to_report_dict(),
                self._resume_signature,
            ),
            assets=assets,
            findings=findings,
            correlations=graph.to_correlations(),
            clusters=graph.clusters,
            completed_at=datetime.now(timezone.utc),
            duration_seconds=self.progress.duration,
            warnings=list(dict.fromkeys([*self._crawl_warnings, *issue_warnings])),
            completeness=completeness,
        )
        mark_runtime_observation(
            report,
            state=self._runtime_observation_state,
            observed_request_count=len(self._observed_requests),
            reason_code=(
                "collector_evidence_complete"
                if self._runtime_observation_state == "collected"
                else (
                    "collector_evidence_incomplete"
                    if self._runtime_observation_state == "partial"
                    else "collector_evidence_unavailable"
                )
            ),
        )
        mark_correlation_quality(report, graph)
        finalize_report(report)
        report.compute_summary()
        return TerminalAnalysisPublicationSnapshotV1.from_finalized_report(report)

    async def _capture_terminal_analysis_snapshot(
        self,
        seed_urls: list[str],
        assets: list[JSAsset],
        findings: list[Finding],
        graph: CorrelationGraph,
    ) -> TerminalAnalysisPublicationSnapshotV1:
        """Persist the terminal analysis boundary before publication begins."""

        snapshot = self._build_terminal_analysis_snapshot(seed_urls, assets, findings, graph)
        await self._store_checkpoint(
            PipelineStage.CLASSIFY,
            seed_urls,
            assets=assets,
            findings=snapshot.findings,
            terminal_analysis_snapshot=snapshot,
        )
        return snapshot

    async def _stage_report(
        self,
        seed_urls: list[str],
        assets: list[JSAsset],
        findings: list[Finding],
        graph: CorrelationGraph,
        *,
        terminal_analysis_snapshot: TerminalAnalysisPublicationSnapshotV1 | None = None,
    ) -> Report:
        """Generate report."""
        self.progress.start_stage(PipelineStage.REPORT, 1)
        snapshot = terminal_analysis_snapshot or self._build_terminal_analysis_snapshot(
            seed_urls,
            assets,
            findings,
            graph,
        )
        report = snapshot.build_report(assets)

        finalize_report(report)
        report.compute_summary()
        if self._storage_owned is False:
            mark_report_presentation_only(
                report,
                reason="mcp_publication_unavailable",
            )
            await self._persist_report(report)
        elif self._storage_owned is not True:
            fail_publication_attempt(
                report,
                phase=PublicationPhase.COMMITTING,
                error_code=PublicationFailureCode.REPORT_PERSISTENCE_UNAVAILABLE,
            )
            mark_report_presentation_only(report, reason="persistence_failed")
        elif not await self._persist_report(report):
            mark_report_presentation_only(report, reason="persistence_failed")
        report.compute_summary()

        self.progress.update(1)
        self.progress.complete_stage()

        return report

    async def _persist_asset(self, asset: JSAsset) -> bool:
        """Persist asset content and metadata before publishing its completion marker."""
        if not self._artifact_store:
            return False

        try:
            await self._artifact_store.store_js(asset.content, asset.url)
            if asset.sourcemap_content:
                asset.sourcemap_hash = asset.sourcemap_hash or await self._artifact_store.store_sourcemap(
                    asset.sourcemap_content,
                    asset.content_hash,
                )
            await self._artifact_store.store_asset_meta(asset)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("asset_store_error", url=asset.url[:100], error=str(e))
            stage = self.progress.current_stage
            if stage not in {
                PipelineStage.DOWNLOAD,
                PipelineStage.NORMALIZE,
            }:
                stage = PipelineStage.DOWNLOAD
            retry_barrier = (
                PipelineStage.CRAWL
                if stage is PipelineStage.DOWNLOAD
                else PipelineStage.DOWNLOAD
            )
            self._retry_barriers.add(retry_barrier.value)
            self._add_completeness_issue(
                code="asset_persistence_failed",
                stage=stage.value,
                message="A JavaScript asset could not be durably persisted",
                retryable=True,
                affected_count=1,
                details={"error": type(e).__name__},
            )
            return False
        return True

    async def _persist_ast(self, content_hash: str, ast: dict[str, Any]) -> bool:
        """Persist a parsed AST before publishing its completion marker."""
        if not self._artifact_store:
            return False

        try:
            await self._artifact_store.store_ast(ast, content_hash)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("ast_store_error", content_hash=content_hash[:16], error=str(e))
            self._retry_barriers.add(PipelineStage.NORMALIZE.value)
            self._add_completeness_issue(
                code="ast_persistence_failed",
                stage=PipelineStage.PARSE.value,
                message="A parsed JavaScript AST could not be durably persisted",
                retryable=True,
                affected_count=1,
                details={"error": type(e).__name__},
            )
            return False
        return True

    async def _persist_asset_metadata(self, asset: JSAsset) -> bool:
        """Persist AST-linked metadata before publishing parse completion."""
        if not self._artifact_store:
            return False
        try:
            await self._artifact_store.store_asset_meta(asset)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("asset_meta_store_error", url=asset.url[:100], error=str(e))
            self._retry_barriers.add(PipelineStage.NORMALIZE.value)
            self._add_completeness_issue(
                code="asset_persistence_failed",
                stage=PipelineStage.PARSE.value,
                message="JavaScript parse metadata could not be durably persisted",
                retryable=True,
                affected_count=1,
                details={"error": type(e).__name__},
            )
            return False
        return True

    async def _persist_report(self, report: Report) -> bool:
        """Persist findings and return whether the authoritative report commit succeeded."""
        begin_publication_attempt(report)
        finding_store = self._finding_store
        if not finding_store:
            fail_publication_attempt(
                report,
                phase=PublicationPhase.COMMITTING,
                error_code=PublicationFailureCode.REPORT_PERSISTENCE_UNAVAILABLE,
            )
            return False

        async def _store_finding(
            finding: Finding,
        ) -> AtomicCommitError | UnsafePathError | None:
            try:
                await finding_store.store_finding(finding)
            except (AtomicCommitError, UnsafePathError) as exc:
                return exc
            except Exception:
                logger.warning(
                    "finding_store_error",
                    finding_id=finding.id,
                    error_code="finding_persistence_failed",
                )
            return None

        finding_batch_size = 16
        for offset in range(0, len(report.findings), finding_batch_size):
            errors = await asyncio.gather(
                *(
                    _store_finding(finding)
                    for finding in report.findings[
                        offset : offset + finding_batch_size
                    ]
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
                        "report_store_error",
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
                "report_store_error",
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
                "report_store_error",
                report_id=report.id,
                error_code=failure.manifest.error_code.value,
            )
            return False
        return True


class BundleInspector:
    """
    Main BundleInspector class - high-level API.
    """

    def __init__(
        self,
        config: Config | None = None,
        on_stage_start: Callable[[PipelineStage], None] | None = None,
        on_stage_complete: Callable[[PipelineStage, StageProgress], None] | None = None,
        on_progress: Callable[[PipelineStage, int, int], None] | None = None,
        on_stage_detail: Callable[[PipelineStage, str], None] | None = None,
        on_resume: Callable[[Report], None] | None = None,
    ) -> None:
        self.config = config or Config()
        self._on_stage_start = on_stage_start
        self._on_stage_complete = on_stage_complete
        self._on_progress = on_progress
        self._on_stage_detail = on_stage_detail
        self._on_resume = on_resume

    async def scan(self, urls: list[str]) -> Report:
        """
        Scan URLs for JS security findings.

        Args:
            urls: URLs to scan

        Returns:
            Report with findings
        """
        # Ensure directories exist
        self.config.ensure_dirs()

        # Resume from the latest stored report when requested
        resumed_report = await self._try_resume_report(urls)
        if resumed_report is not None:
            if self._on_resume:
                self._on_resume(resumed_report)
            return resumed_report

        # Run orchestrator
        orchestrator = Orchestrator(self.config)

        # Attach progress callbacks
        if self._on_stage_start:
            orchestrator.progress.on_stage_start = self._on_stage_start
        if self._on_stage_complete:
            orchestrator.progress.on_stage_complete = self._on_stage_complete
        if self._on_progress:
            orchestrator.progress.on_progress = self._on_progress
        if self._on_stage_detail:
            orchestrator.progress.on_stage_detail = self._on_stage_detail

        return await orchestrator.run(urls)

    async def _try_resume_report(self, urls: list[str]) -> Report | None:
        """Load the latest stored report for the configured job when resuming."""
        job_id = self.config.job_id
        if not self.config.resume or not job_id:
            return None

        try:
            repository = JobRepository(self.config.cache_dir)
            job_root, owned = repository.prepare_job(
                job_id,
                "local",
                create=False,
                allow_legacy=True,
            )
            if job_root is None:
                return None
            if owned:
                report = await repository.get_report(job_id, "local")
            else:
                report = await FindingStore(job_root).get_latest_report()
            if report is None or not report_matches_resume_signature(
                report,
                expected_job_id=job_id,
                seed_urls=urls,
                expected_signature=build_remote_resume_signature(self.config),
            ):
                return None
            if not owned:
                if runtime_observation_marker(report) is None:
                    mark_runtime_observation(
                        report,
                        state="not_collected",
                        observed_request_count=0,
                        reason_code="collector_evidence_unavailable",
                    )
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
                    state="partial",
                    observed_request_count=0,
                    reason_code="legacy_resume_runtime_observation_unknown",
                )
                repaired = True
            if correlation_quality_marker(report) is None:
                ensure_correlation_quality_marker(report)
                repaired = True
            if not is_canonical_report(report):
                finalize_report(report)
                repaired = True
            if repaired:
                report.compute_summary()
                try:
                    await FindingStore(job_root).store_report(report)
                except (AtomicCommitError, UnsafePathError):
                    raise
                except Exception as e:
                    logger.warning(
                        "resume_report_store_error",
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
            logger.warning(
                "resume_report_load_error",
                job_id=job_id,
                error=str(e),
            )
            return None

    @classmethod
    async def quick_scan(cls, url: str) -> Report:
        """
        Quick scan a single URL with default settings.

        Args:
            url: URL to scan

        Returns:
            Report with findings
        """
        finder = cls()
        return await finder.scan([url])
