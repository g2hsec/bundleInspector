"""
Pipeline orchestrator - main entry point.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import tempfile
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from concurrent.futures import ProcessPoolExecutor
from contextlib import AbstractContextManager, AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import cache
from heapq import heappush, heapreplace
from inspect import isawaitable
from itertools import islice
from time import perf_counter
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal, TypedDict, TypeVar, cast
from urllib.parse import urljoin, urlparse

import httpx
import structlog
from cryptography.exceptions import InvalidTag

from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.classifier.scoring import ScoreCalculator
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.collector.scope import ScopePolicy, normalize_url
from bundleInspector.collector.static import MultiPageStaticCollector, StaticCollector
from bundleInspector.config import Config
from bundleInspector.core.admission_dimensions import (
    AdmissionDimensions,
    remote_analysis_dimensions,
    snapshot_parse_dimensions,
)
from bundleInspector.core.asset_analysis import (
    analyze_asset_task_with_telemetry,
    analyze_virtual_source_task,
    init_worker,
)
from bundleInspector.core.asset_analyzer import (
    AssetAnalyzer,
    _asset_enrichment_event,
    _ir_incomplete_event,
    _virtual_event_summary,
    virtual_source_work_bytes,
)
from bundleInspector.core.asset_executor import (
    SlotOutcome,
    WorkerCleanupError,
    WorkerFailure,
    configured_worker_count,
    run_configured_asset_slots,
    stop_worker_processes,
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
from bundleInspector.core.collection_limits import (
    BYPASS_NOTE_CODE,
    LARGE_BODY_CONCURRENCY,
    LARGE_BODY_SPOOL_BYTES,
    STORAGE_CEILING_CODE,
    BypassLedger,
    CollectionLimitPolicy,
    analysis_unbounded,
)
from bundleInspector.core.completeness_limits import (
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_CODE,
    HEADLESS_RUNTIME_OBSERVATION_LIMIT_MESSAGE,
    MAX_COMPLETENESS_COUNTER,
    MAX_COMPLETENESS_STATUS_CODES,
    MAX_HEADLESS_RUNTIME_REQUEST_OBSERVATIONS,
    MAX_HEADLESS_RUNTIME_WEBSOCKET_OBSERVATIONS,
)
from bundleInspector.core.completeness_semantics import (
    CHECKPOINT_PERSISTENCE_FAILED_CODE,
    COVERAGE_PRESERVED_KEY,
    analysis_event_issue,
    merge_coverage_preserved,
)
from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    ensure_correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.dedup import (
    SOURCE_ALIAS_URLS_METADATA_KEY,
    DedupCache,
    source_alias_urls,
)
from bundleInspector.core.informational_events import status_issues
from bundleInspector.core.isolated_normalization import run_isolated_normalization
from bundleInspector.core.local_asset_execution import asset_aggregate_issue_details
from bundleInspector.core.performance_cli import record_local_checkpoint
from bundleInspector.core.performance_remote import (
    bind_remote_identity,
    observe_remote_publication,
    observe_remote_run,
    remote_analysis,
    remote_asset,
    remote_checkpoint,
    remote_collection_complete,
    remote_publication_result,
    remote_terminal,
)
from bundleInspector.core.progress import PipelineStage, ProgressTracker, StageProgress
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter, http_retry_delay
from bundleInspector.core.remote_asset_lifetime import (
    RemoteAnalysisRequest,
    RemoteAssetBodies,
    RemoteInputFailure,
    RemoteVirtualSourceRequest,
    SourceMapSnapshotReference,
    analyze_remote_referenced_asset,
    analyze_remote_virtual_source,
    initialize_remote_analysis_worker,
)
from bundleInspector.core.remote_asset_parse import (
    RemoteParseSummary,
    restore_remote_parse_results,
    run_remote_parse_stage,
)
from bundleInspector.core.remote_sourcemap_preparation import (
    SOURCEMAP_PROBE_LEDGER_STATE_KEY,
    UndeclaredSourceMapPolicy,
    apply_remote_sourcemap_preparation,
    prepare_remote_sourcemaps,
    supports_remote_sourcemap_worker,
    validate_restored_sourcemaps,
)
from bundleInspector.core.report_finalizer import (
    BUILTIN_COLLECTOR_TERMINAL_CODES,
    canonical_collector_terminal_code,
    correlation_graph_completeness_issue,
    finalize_report,
    is_canonical_report,
    mark_report_presentation_only,
    normalize_collector_terminal_issues,
)
from bundleInspector.core.resource_admission import settled_io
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
    can_form_request,
    normalized_origin,
    origin_bound_auth_headers,
)
from bundleInspector.core.security import is_url_safe, url_block_hint
from bundleInspector.core.semantic_sarg import SargMaterialization
from bundleInspector.core.server_info.observer import (
    ServerInfoObserver,
    observe_download,
    response_hooks,
)
from bundleInspector.core.server_info.report import build_server_info
from bundleInspector.core.server_info.state import (
    NOTE_CODE as SERVER_INFO_NOTE_CODE,
)
from bundleInspector.core.server_info.state import (
    STATE_KEY as SERVER_INFO_STATE_KEY,
)
from bundleInspector.core.server_info.state import (
    ServerInfoState,
)
from bundleInspector.core.source_limits import AstStorageLimit
from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.core.web_encoding import script_encoding as resolve_script_encoding
from bundleInspector.core.worker_reserve import current_worker_reserve, shares_workers
from bundleInspector.correlator.cluster import ClusterBuilder
from bundleInspector.correlator.cross_module_taint import (
    CROSS_MODULE_COMPONENT,
    SUMMARY_STATE_KEY,
    CrossModuleSummaries,
    analyzed_files,
    new_cross_module_flows,
)
from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.correlator.member_path_linker import (
    MemberPathApplier,
    plan_member_path_links,
)
from bundleInspector.correlator.module_export_linker import (
    COMPONENT as MODULE_EXPORT_COMPONENT,
)
from bundleInspector.correlator.module_export_linker import (
    MODULE_EXPORT_STATE_KEY,
    LinkApplier,
    ModuleExportSummaries,
    plan_module_export_links,
)
from bundleInspector.normalizer.beautify import Beautifier, NormalizationResult
from bundleInspector.normalizer.line_mapping import LineMapper
from bundleInspector.normalizer.sourcemap import (
    SourceMapInfo,
    SourceMapResolver,
    sourcemap_header_reference,
)
from bundleInspector.parser.bundle_runtime import (
    EMPTY_FACTS,
    KIND_NEXT_PAGE_CHUNK,
    KIND_SERVICE_WORKER,
    KIND_SHARED_WORKER,
    KIND_WORKER,
    MAX_CHUNK_FILENAMES,
    MAX_CHUNK_IDS,
    MAX_REFERENCES,
    BundleRuntimeFacts,
    ResolvedRuntimeUrl,
    analyze_parsed_bundle,
    chunk_filename_demand,
    resolve_runtime_urls,
)
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser, ParseResult
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    AtomicReadLimitError,
    UnsafePathError,
)
from bundleInspector.storage.finding_store import (
    CheckpointSizeLimitError,
    FindingStore,
    store_finding_copies,
    supports_analysis_finding_journal,
    supports_journal_report_storage,
)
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
    ServerInfoReport,
    TerminalAnalysisPublicationSnapshotV1,
    TerminalAnalysisPublicationSnapshotV2,
    merge_provenance,
)
from bundleInspector.storage.persisted_body_fallback import PersistedBodyFallback
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import SourceMapUnavailable
from bundleInspector.storage.worker_transport import WorkerResourceError
from bundleInspector.utils.process_tuning import tune_garbage_collection

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import ServerProbeCache
    from bundleInspector.reporter.journal_command import JournalCommandReport
    from bundleInspector.storage.report_source_reader import ReportSourceReader


class _ReportStoreOptions(TypedDict, total=False):
    findings: JournalFindings
    source_reader: ReportSourceReader


class _ReportSourceOptions(TypedDict, total=False):
    source_reader: ReportSourceReader


logger = structlog.get_logger()

_T = TypeVar("_T")
_CollectorT = TypeVar("_CollectorT")
_ReferenceBodyKind = Literal["captured_bytes", "inline_utf8"]


def _native_method_pins(owner_type: type) -> tuple[tuple[str, object], ...]:
    return tuple(
        (name, getattr(getattr(owner_type, name), "__func__", getattr(owner_type, name)))
        for name, value in vars(owner_type).items()
        if callable(value) or isinstance(value, (staticmethod, classmethod))
    )


_JOURNAL_COLLABORATOR_PINS = (
    (Correlator, _native_method_pins(Correlator)),
    (RiskClassifier, _native_method_pins(RiskClassifier)),
    (ClusterBuilder, _native_method_pins(ClusterBuilder)),
    (ScoreCalculator, _native_method_pins(ScoreCalculator)),
)


def _supports_journal_collaborators(correlator: object, classifier: object | None = None) -> bool:
    """Keep injected collaborators on the existing native-list contract."""
    collaborators = [
        (correlator, _JOURNAL_COLLABORATOR_PINS[0]),
        (getattr(correlator, "_cluster_builder", None), _JOURNAL_COLLABORATOR_PINS[2]),
    ]
    if classifier is not None:
        collaborators.extend((
            (classifier, _JOURNAL_COLLABORATOR_PINS[1]),
            (getattr(classifier, "_calculator", None), _JOURNAL_COLLABORATOR_PINS[3]),
        ))
    for owner, (owner_type, methods) in collaborators:
        if type(owner) is not owner_type:
            return False
        for name, expected in methods:
            method = getattr(owner, name, None)
            if getattr(method, "__func__", method) is not expected:
                return False
    return True


class _ReferenceBodyUnavailable(Exception):
    """A valid descriptor names no readable authenticated body in this job store."""


class _CapturedBodyRejected(Exception):
    """A captured response body exceeds the body limit of its URL (never an integrity failure)."""

    def __init__(self, url: str, reason: str, size: int) -> None:
        super().__init__(f"captured JavaScript body refused ({reason})")
        self.url = url
        self.reason = reason
        self.size = size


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


@dataclass(frozen=True)
class _FrontierAssetFacts:
    """What one parsed asset statically says about scripts it can load.

    Process-local and never checkpointed: a resumed run derives it again from the restored
    parse results, so no stage-state key depends on it.
    """

    imports: tuple[str, ...]
    runtime: BundleRuntimeFacts
    error: str | None = None


# A chunk URL whose base the bundle does not state (no public path, a page-relative one) is
# an inference. At most this many URLs of such a set are requested until one of them has
# actually been collected as a script; only then is the rest of the set followed.
_FRONTIER_INFERRED_BASE_PROBES = 3
# Resolution bases of one asset: its own URL and every other URL it was served at. Each base is a
# resolution of the asset's imports and runtime of its own, so the work of one asset is its bases
# times what one base costs (an import specifier, a runtime reference or a chunk-filename
# evaluation - at most MAX_CHUNK_FILENAMES of those - is one unit). Bases are dropped (and the cut
# reported) only when resolving all of them would exceed the work budget, which is what this many
# bases of a runtime at the chunk-filename bound cost; at least this many are always resolved. An
# asset with little to resolve is resolved against every URL it was served at, and one with nothing
# to resolve (a body that imports nothing) needs no base at all.
_FRONTIER_MAX_RESOLUTION_BASES = 8
_FRONTIER_RESOLUTION_WORK_BUDGET = _FRONTIER_MAX_RESOLUTION_BASES * MAX_CHUNK_FILENAMES
# A collected response confirms an inferred chunk base only when it is a script: not an HTML
# document (a single-page application's history fallback answers every path with its page),
# not empty, and not one body served for several URLs. The sniff reads the start of the body,
# after a byte-order mark, whitespace and leading HTML comments, and tolerates the spaces the
# beautifier puts into markup (`< html lang = "en" >`). Real JavaScript never starts like this.
_FRONTIER_SNIFF_BYTES = 4096
_FRONTIER_HTML_DOCUMENT = re.compile(
    rb"(?:<!--(?:[^-]|-(?!->)){0,2048}-->\s{0,256}){0,8}<\s{0,64}(?:!\s{0,64}doctype\s+html|html|head|body)\b",
    re.IGNORECASE,
)
_FRONTIER_LEADING_NOISE = b"\xef\xbb\xbf \t\r\n\f\v"


class _FrontierLargestFirst:
    """A URL ordered in reverse, so heapq's min-heap keeps the largest selected URL on top.

    A preferred URL (F-05 §11: first-party, in-scope) orders before every other URL.
    """

    __slots__ = ("url", "key")

    def __init__(self, url: str, preferred: bool = False) -> None:
        self.url = url
        self.key = (not preferred, url)

    def __lt__(self, other: _FrontierLargestFirst) -> bool:
        return self.key > other.key


# Bounds that used to be spelled as `crawler.max_js_files` but are not work limits, so they must
# survive that cap being lifted. `_FRONTIER_ROUND_URLS` caps one expansion round because
# `_FrontierSelection` is O(limit) in memory; what a round leaves out is rediscovered next round,
# so bounded rounds still reach every dependency. `_FRONTIER_MAX_ROUNDS` is the runaway guard on
# the expansion loop itself. Both equal the cap's own default, so a scan that does not lift the cap
# behaves exactly as before.
_FRONTIER_ROUND_URLS = 1000
_FRONTIER_MAX_ROUNDS = 1000
# How a bundle runtime reference kind loads its script. A worker script (dedicated, shared or
# service) runs in its own global scope, whose relative URLs resolve against the script itself
# (F02-8 basis `worker_relative`); every other runtime reference is a module/chunk import.
_FRONTIER_KIND_LOAD_METHODS: Mapping[str, LoadMethod] = MappingProxyType({
    KIND_NEXT_PAGE_CHUNK: LoadMethod.MANIFEST,
    KIND_WORKER: LoadMethod.WORKER,
    KIND_SHARED_WORKER: LoadMethod.WORKER,
    KIND_SERVICE_WORKER: LoadMethod.WORKER,
})


def _asset_document_base(asset: JSAsset) -> str:
    """The base URL of the document an asset's primary path runs in, when recorded.

    A chunk or module the asset loads runs in that same document, so it inherits the base; a
    worker script does not (it resolves against itself). Empty when no path of the asset's
    primary document recorded a base distinct from the document URL.
    """
    if asset.load_method is LoadMethod.WORKER:
        return ""
    return min(
        (
            item.document_base_url
            for item in asset.provenance
            if item.document_base_url and item.load_context == asset.load_context
            and item.method is not LoadMethod.WORKER
        ),
        default="",
    )


class _FrontierSelection:
    """The ``limit`` smallest new candidate URLs of one round, with every path naming them.

    Memory is O(limit): a candidate beyond the limit is only counted (exactly, by URL), never
    turned into a reference. Selecting by URL order keeps the deterministic contract of the
    global JavaScript cap (``max_js_files``): the same URLs survive as when every candidate is
    materialised and sorted. ``preferred`` URLs (F-05 §11: first-party, in-scope) are selected
    before all others, each group in URL order.
    """

    def __init__(self, limit: int, preferred: Callable[[str], bool] | None = None) -> None:
        self.limit = max(0, limit)
        self.discovered: set[str] = set()
        self._heap: list[_FrontierLargestFirst] = []
        # Each selected URL's paths, with the base URL of the document each path runs in when it
        # is not the document URL itself (`AssetProvenance.document_base_url`).
        self._paths: dict[str, dict[tuple[str, str, str, str], str]] = {}
        self._preferred = preferred

    def offer(
        self, url: str, initiator: str, load_context: str, method: LoadMethod,
        document_base_url: str = "",
    ) -> None:
        self.discovered.add(url)
        key = (url, initiator, load_context, method.value)
        paths = self._paths.get(url)
        if paths is not None:
            known = paths.get(key)
            if known is None or (
                document_base_url and (not known or document_base_url < known)
            ):
                paths[key] = document_base_url
            return
        if self.limit == 0:
            return
        candidate = _FrontierLargestFirst(
            url, self._preferred is not None and self._preferred(url),
        )
        if len(self._heap) < self.limit:
            heappush(self._heap, candidate)
        elif candidate.key < self._heap[0].key:
            del self._paths[heapreplace(self._heap, candidate).url]
        else:
            return
        self._paths[url] = {key: document_base_url}

    def references(self) -> list[JSReference]:
        """Selected candidates as references in URL order, each with all of its paths."""
        ordered: list[JSReference] = []
        for url in sorted(self._paths):
            paths = self._paths[url]
            provenance = [
                AssetProvenance(
                    url=path_url,
                    initiator=initiator,
                    load_context=load_context,
                    method=LoadMethod(method),
                    document_base_url=paths[(path_url, initiator, load_context, method)],
                )
                for path_url, initiator, load_context, method in sorted(paths)
            ]
            primary = provenance[0]
            ordered.append(JSReference(
                url=url,
                initiator=primary.initiator,
                load_context=primary.load_context,
                document_base_url=primary.document_base_url,
                method=primary.method,
                provenance=provenance,
            ))
        return ordered


class _FrontierGroup:
    """In-scope chunk URLs of one runtime that share one unstated (inferred) base.

    ``members`` maps a URL to its identity, kind and position in a complete resolution (the
    probes are the first unrequested members in that order).
    """

    __slots__ = ("members", "identities", "confirmed")

    def __init__(self) -> None:
        self.members: dict[str, tuple[str, str, tuple[int | str, ...]]] = {}
        self.identities: set[str] = set()
        self.confirmed = False


class _FrontierResolution:
    """One asset's runtime resolved against one base, kept while the fixed point runs.

    Chunk ids that are pooled later are resolved incrementally: only the new ids, within the
    asset's ``MAX_CHUNK_FILENAMES`` budget. Rejected URLs (out of scope, unparseable) are never
    stored, so they are never evaluated again. ``placed`` remembers where each URL of the
    complete resolution belongs; a stated URL leaves ``stated`` once it is known.
    """

    __slots__ = (
        "runtime", "documents", "chunk_ids", "resolved_ids", "spent", "placed", "stated",
        "groups", "dirty",
    )

    def __init__(self, runtime: BundleRuntimeFacts, documents: tuple[str, ...]) -> None:
        self.runtime = runtime
        self.documents = documents
        # The pooled-id tuple last resolved: the pools hand out the same object until they grow.
        self.chunk_ids: tuple[str, ...] = ()
        self.resolved_ids: set[str] = set()
        self.spent = 0
        self.placed: dict[str, tuple[tuple[int | str, ...], str]] = {}
        self.stated: dict[str, tuple[str, str]] = {}
        self.groups: dict[str, _FrontierGroup] = {}
        self.dirty = True


class _FrontierImports:
    """In-scope import targets of one asset against one base, resolved once."""

    __slots__ = ("sources", "targets", "dirty")

    def __init__(self, sources: tuple[str, ...], targets: tuple[str, ...]) -> None:
        self.sources = sources
        self.targets = targets
        self.dirty = True


class _FrontierState:
    """What one dependency-frontier fixed point memoizes; released when it ends.

    ``pools`` holds the chunk ids announced per chunk-loading global (insertion order, bounded)
    and ``merged_ids`` each asset's own ids plus its pools, rebuilt only when a pool it reads
    grew. ``script_bodies`` caches, per content hash, whether a collected response may confirm
    an inferred base; ``single_identities`` are the identities already offered for confirmation.
    ``base_work`` keeps each asset's per-base resolution work for the inputs it was computed from.
    """

    __slots__ = (
        "pools", "pooled_hashes", "merged_ids", "resolutions", "imports", "script_bodies",
        "single_identities", "base_work",
    )

    def __init__(self) -> None:
        self.pools: dict[str, dict[str, None]] = {}
        self.pooled_hashes: set[str] = set()
        self.merged_ids: dict[
            str, tuple[BundleRuntimeFacts, tuple[int, ...], tuple[str, ...]]
        ] = {}
        self.resolutions: dict[tuple[str, str], _FrontierResolution] = {}
        self.imports: dict[tuple[str, str], _FrontierImports] = {}
        self.script_bodies: dict[str, bool] = {}
        self.single_identities: set[str] = set()
        self.base_work: dict[
            str, tuple[BundleRuntimeFacts, tuple[str, ...], tuple[str, ...], int]
        ] = {}


_PERSISTED_RESPONSE_HEADERS = frozenset({
    "content-type",
    "content-length",
    "cache-control",
    "etag",
    "last-modified",
})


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
]

# (index, body, language hint, config, declared WHATWG encoding of the body - FIX-RX3)
_ParseWorkerPayload = tuple[int, bytes, Any, Config, str | None]
_ParseWorkerResult = tuple[int, ParseResult]
_PARSE_WORKER: JSParser | None = None


def _init_parse_worker(config: Config) -> None:
    """Build one parser per isolated parse worker process."""
    tune_garbage_collection()
    global _PARSE_WORKER
    _PARSE_WORKER = JSParser.from_parser_config(
        config.parser,
        temp_dir=config.temp_dir,
    )


def _parse_asset_task(payload: _ParseWorkerPayload) -> _ParseWorkerResult:
    """Parse one asset entirely inside a killable worker process."""
    global _PARSE_WORKER
    index, content, language_hint, config, encoding = payload
    if _PARSE_WORKER is None:
        _init_parse_worker(config)
    assert _PARSE_WORKER is not None
    return (
        index,
        _PARSE_WORKER.parse(
            decode_js_bytes(content, encoding=encoding),
            language_hint=language_hint,
        ),
    )


def _terminate_process_pool(pool: ProcessPoolExecutor) -> None:
    """Terminate active workers before non-waiting shutdown after a bounded timeout."""
    stop_worker_processes(pool, 1)
    pool.shutdown(wait=False, cancel_futures=True)


def _parallel_workers() -> int:
    """Worker count from the shared legacy execution policy."""
    from bundleInspector.core.execution_policy import legacy_worker_count

    return legacy_worker_count()


# While a submitted item has not reported its start, the parent re-reads the start channel this
# often (only during worker start-up, which `startup_timeout` bounds).
_START_REPORT_POLL_S = 0.25


def _receive_start_reports(
    channel: Any,
    started_items: Mapping[int, int],
    windows: Sequence[float],
    stops: list[float],
    submitted_ns: int,
    unreported: set[int],
) -> None:
    """Set each reported item's stop instant to its start + window (S-3).

    The parent is the channel's only reader, so a non-empty channel holds a whole report and
    reading it never blocks. Reports of other batches (unknown tokens) are ignored.
    """
    while channel is not None and not channel.empty():
        token, start_ns = channel.get()
        index = started_items.get(token)
        if index is not None and index in unreported:
            unreported.discard(index)
            stops[index] = max(submitted_ns, start_ns) + int(windows[index] * 1_000_000_000)


async def _run_bounded_process_batches(
    task: Callable[[Any], Any],
    payloads: list[Any],
    *,
    workers: int,
    timeout: float,
    initializer: Callable[..., None],
    initargs: tuple[Any, ...],
    timeout_for: Callable[[Any], float] | None = None,
    startup_timeout: float | None = None,
    on_batch: Callable[[list[Any], list[Any | BaseException]], Awaitable[None]] | None = None,
) -> list[Any | BaseException]:
    """Run killable worker batches without timing work queued behind another asset.

    At most ``workers`` payloads are submitted at once.  A timeout therefore measures a
    payload that has an available worker slot, rather than time spent in an unbounded executor
    queue.  A timed-out batch is terminated before later payloads continue in a fresh pool.

    Each payload's window is ``timeout_for(payload)`` (default ``timeout``) and starts when its
    worker begins it (S-3): a fresh pool spawns, imports and initializes its workers after the
    first submissions, which is not the item's work. The worker reports its start instant on the
    pool's start channel and runs its task under a work deadline that ends where the parent's
    window for it ends (core.analysis_deadline), so analysis can return what completed before the
    pool is stopped. An item whose start has not been reported is given ``startup_timeout``
    (``performance.worker_start_timeout_s``) on top of its window from submission; without it,
    such an item is timed from its submission.

    ``on_batch(batch, results)`` receives each batch's payloads and results as soon as the batch
    ends, in payload order.
    """
    if not payloads:
        return []

    import math
    import multiprocessing
    import time
    from contextlib import nullcontext
    from functools import partial
    from itertools import count

    from bundleInspector.core.analysis_deadline import (
        initialize_with_start_channel,
        run_started_work,
    )
    from bundleInspector.core.performance_worker import create_worker_observer

    observer = create_worker_observer()

    def observed_boundary(boundary: str) -> AbstractContextManager[None]:
        return observer.span(boundary) if observer is not None else nullcontext()

    loop = asyncio.get_running_loop()
    batch_size = max(1, min(workers, len(payloads)))
    payload_iter = iter(payloads)
    results: list[Any | BaseException] = []
    pool: ProcessPoolExecutor | None = None
    # The start channel of the current pool (the pool's processes use the same default context).
    start_channel: Any = None
    tokens = count()

    def close_start_channel() -> None:
        nonlocal start_channel
        channel, start_channel = start_channel, None
        if channel is not None:
            channel.close()

    try:
        while True:
            batch = list(islice(payload_iter, batch_size))
            if not batch:
                break
            if pool is None:
                pool_initializer, pool_initargs = (
                    observer.pool_options(initializer, initargs)
                    if observer is not None
                    else (initializer, initargs)
                )
                start_channel = multiprocessing.get_context().SimpleQueue()
                with observed_boundary("pool_setup"):
                    pool = ProcessPoolExecutor(
                        max_workers=batch_size,
                        initializer=initialize_with_start_channel,
                        initargs=(start_channel, pool_initializer, pool_initargs),
                    )

            futures = []
            references = []
            windows = [timeout if timeout_for is None else timeout_for(payload) for payload in batch]
            started_ns = time.monotonic_ns()
            # Each item's stop instant: its window from its reported start; until that report,
            # its window plus the start-up bound from submission.
            startup_ns = (
                int(startup_timeout * 1_000_000_000)
                if startup_timeout is not None and math.isfinite(startup_timeout) and startup_timeout > 0
                else 0
            )
            stops: list[float] = [
                started_ns + int(window * 1_000_000_000) + (startup_ns if window > 0 else 0)
                if math.isfinite(window) else math.inf
                for window in windows
            ]
            started_items: dict[int, int] = {}
            unreported: set[int] = set()
            try:
                for index, (payload, window) in enumerate(zip(batch, windows, strict=True)):
                    submitted_task, submitted_payload, reference = (
                        observer.prepare(task, payload)
                        if observer is not None
                        else (task, payload, None)
                    )
                    references.append(reference)
                    # A positive, finite window is also the child's work deadline; any other
                    # value (the parent then only waits) submits the task unchanged.
                    deadline_task: Callable[[Any], Any] = submitted_task
                    if math.isfinite(window) and window > 0:
                        token = next(tokens)
                        started_items[token] = index
                        unreported.add(index)
                        deadline_task = partial(run_started_work, submitted_task, token, window)
                    with observed_boundary("submit"):
                        futures.append(loop.run_in_executor(pool, deadline_task, submitted_payload))
            except BaseException as exc:
                if observer is not None:
                    for reference in references:
                        observer.missing(reference)
                doomed_pool, pool = pool, None
                with observed_boundary("shutdown"):
                    await asyncio.to_thread(_terminate_process_pool, doomed_pool)
                close_start_channel()
                results.extend(exc for _ in batch)
                if on_batch is not None:
                    await on_batch(batch, results[-len(batch):])
                continue

            try:
                with observed_boundary("wait"):
                    done, pending = await asyncio.wait(futures, timeout=max(windows))
                    # Each window counted from submission has passed. An item whose worker began
                    # it later keeps its whole window from that start; one still starting is
                    # waited for (bounded by the start-up allowance), re-reading its report.
                    while pending:
                        _receive_start_reports(
                            start_channel, started_items, windows, stops, started_ns, unreported,
                        )
                        open_items = [
                            index for index, future in enumerate(futures) if future in pending
                        ]
                        wait_ns = max(stops[index] for index in open_items) - time.monotonic_ns()
                        if wait_ns <= 0:
                            break
                        wait_s = None if math.isinf(wait_ns) else wait_ns / 1_000_000_000
                        if any(index in unreported for index in open_items):
                            wait_s = (
                                _START_REPORT_POLL_S if wait_s is None
                                else min(wait_s, _START_REPORT_POLL_S)
                            )
                        done, pending = await asyncio.wait(pending, timeout=wait_s)
                _receive_start_reports(
                    start_channel, started_items, windows, stops, started_ns, unreported,
                )
            except BaseException:
                if observer is not None:
                    for reference in references:
                        observer.missing(reference)
                doomed_pool, pool = pool, None
                with observed_boundary("shutdown"):
                    await asyncio.to_thread(_terminate_process_pool, doomed_pool)
                close_start_channel()
                raise

            for future, reference, window in zip(futures, references, windows, strict=True):
                if future in pending:
                    future.cancel()
                    if observer is not None:
                        observer.missing(reference)
                    results.append(
                        TimeoutError(f"asset work exceeded {window:.3f}s")
                    )
                    continue
                try:
                    with observed_boundary("receive"):
                        value = future.result()
                        if observer is not None:
                            value = observer.result(value, reference)
                    results.append(value)
                except BaseException as exc:
                    if observer is not None:
                        observer.missing(reference)
                    results.append(exc)

            if pending:
                doomed_pool, pool = pool, None
                with observed_boundary("shutdown"):
                    await asyncio.to_thread(_terminate_process_pool, doomed_pool)
                close_start_channel()
            if on_batch is not None:
                await on_batch(batch, results[-len(batch):])
    finally:
        if pool is not None:
            with observed_boundary("shutdown"):
                await asyncio.to_thread(
                    pool.shutdown,
                    wait=True,
                    cancel_futures=True,
                )
        close_start_channel()

    return results


def _asset_work_timeout(
    config: Config, content: object, sourcemap: object = None, virtual_bytes: int | None = None,
    *, is_first_party: object = False,
) -> float:
    """Window of one asset's parse/analysis work: base + size allowance (bounded).

    Analysis also covers the original sources of the asset's parsed map that the same work item
    analyzes as virtual sources (R4-04): ``virtual_bytes`` when given (the sources left to it by
    their own work items, `core.virtual_source_work`), else all of them; parsing passes no map.
    The work of a first-party asset collected without the default limits is held to
    ``parser.first_party_analysis_timeout_ceiling`` instead (F-05 §10).
    """
    from bundleInspector.core.analysis_deadline import effective_work_timeout

    unbounded = analysis_unbounded(config.crawler, is_first_party)
    size = len(content) if isinstance(content, (bytes, bytearray, str)) else None
    if virtual_bytes is None:
        virtual_bytes = virtual_source_work_bytes(sourcemap, unbounded=unbounded)
    if virtual_bytes:
        size = (size or 0) + virtual_bytes
    return effective_work_timeout(
        config.parser.analysis_worker_timeout,
        config.parser.analysis_worker_timeout_per_mib,
        size,
        config.parser.first_party_analysis_timeout_ceiling if unbounded else None,
    )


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
# F-05 §10: the supplemental source budget of a first-party, in-scope asset.
_MAX_FIRST_PARTY_SUPPLEMENTAL_SOURCE_BYTES = 256 * 1024 * 1024
_CHECKPOINT_PERSISTENCE_FAILED_MESSAGE = (
    "A pipeline checkpoint could not be stored; a resume repeats the work done since the last "
    "stored checkpoint"
)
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
# Every checkpoint this version writes is job-scoped: `asset_hashes` names every asset of the job,
# the normalize / parse completion keys cover every asset that completed those stages and the stage
# is one every listed asset reached - also inside a dependency-frontier round. A checkpoint without
# the marker predates that and is reconciled on load (`_reconcile_unscoped_checkpoint`).
_JOB_SCOPED_CHECKPOINT_KEY = "job_scoped_checkpoint"
_JOB_SCOPED_CHECKPOINT_VERSION = 1
_CUMULATIVE_COMPLETION_KEYS = ("normalize_complete_hashes", "parse_complete_hashes")
_CAP_LOSS_LEDGER_CHECKPOINT_KEY = "_cap_loss_ledger"
_CAP_ISSUES_CHECKPOINT_KEY = "_collector_cap_issues"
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
    "headless_response_body_admission_cap",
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


def _checkpoint_hash_set(value: object) -> set[str]:
    """The content hashes a checkpoint list holds (anything that is not a non-empty string is ignored)."""
    if not isinstance(value, list | tuple | set | frozenset):
        return set()
    return {item for item in value if isinstance(item, str) and item}


@cache
def _checkpoint_json_timezone_type() -> type:
    """Pin the native JSON datetime offset type across supported Pydantic v2 releases."""
    from pydantic_core import SchemaValidator

    # Early pydantic-core versions do not export their timezone class. Derive
    # its exact type from a fixed native parse, never from checkpoint input.
    stamp = SchemaValidator({"type": "datetime"}).validate_json('"2000-01-01T00:00:00+01:00"')
    return type(stamp.tzinfo)


def _checkpoint_journal_records(findings: Iterable[Finding]) -> Iterable[Finding]:
    """Translate only JSON-decoded native timestamp offsets for the journal."""
    json_timezone_type = _checkpoint_json_timezone_type()
    for finding in findings:
        if (
            type(finding) is Finding
            and type(stamp := finding.created_at) is datetime
            and json_timezone_type is not timezone
            and type(stamp.tzinfo) is json_timezone_type
            and (offset := stamp.utcoffset()) is not None
        ):
            # replace preserves local time, microseconds and fold. Custom
            # tzinfo implementations still reach the closed codec unchanged.
            finding = finding.model_copy(update={
                "created_at": stamp.replace(tzinfo=timezone(offset)),
            })
        yield finding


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
            self.parser, self.ir_builder, self.rule_engine, self.dedup,
            first_party_unbounded=config.crawler.first_party_unbounded,
        )
        # Cross-module DOM flows (TNT-08): the summary each analyzed asset returns with its
        # findings, kept across a resume in the checkpoint and linked before correlation.
        self._cross_module_summaries = CrossModuleSummaries()
        # Bundler module exports (F02-5): the summary each analyzed asset returns with its
        # findings, kept across a resume in the checkpoint and linked before correlation.
        self._module_export_summaries = ModuleExportSummaries()

        # Initialize rate limiter
        self.rate_limiter = AdaptiveRateLimiter(
            base_interval=config.crawler.rate_limit,
            max_concurrent=config.crawler.max_concurrent,
            per_domain=True,
        )
        # F-05: what the first-party unbounded policy let through, for the summary note. Every
        # policy view of this scan (`_limits`, the collectors', the source map resolver's) shares it.
        self._bypass_ledger = BypassLedger()
        self._server_info = ServerInfoState(config.server_info)
        # Set by a multi-target run: probe results its sub-jobs share.
        self.server_probe_cache: ServerProbeCache | None = None
        self._response_observer = ServerInfoObserver(
            self._server_info, lambda: self.scope, lambda url: bool(self._origin_bound_auth_headers(url)))
        # At most `LARGE_BODY_CONCURRENCY` downloads above `LARGE_BODY_SPOOL_BYTES` at once; made
        # for the event loop of the download stage that uses it.
        self._large_download_semaphore: asyncio.Semaphore | None = None

        # Runtime storage
        self.job_id = config.job_id or str(uuid.uuid4())
        self.config.job_id = self.job_id
        self._artifact_store: ArtifactStore | None = None
        self._finding_store: FindingStore | None = None
        self._storage_owned: bool | None = None
        self._init_storage()

        # State
        self._seed_urls: list[str] = []
        # (seeds, origins) memo for `_flat_credential_origins`; the seed list is assigned
        # after construction, so the memo is keyed by it rather than computed once.
        self._flat_credential_origin_cache: tuple[tuple[str, ...], frozenset[tuple[str, str, int]]] | None = None
        self._assets: list[JSAsset] = []
        self._findings: list[Finding] | JournalFindings = []
        self._parse_results: dict[str, Any] = {}  # content_hash -> parse result
        self._parse_summaries: dict[str, RemoteParseSummary] = {}
        # Legacy-execution dependency evidence per content hash, bound to the parse result it
        # was derived from (a re-parse replaces the entry).
        self._frontier_facts: dict[str, tuple[ParseResult, _FrontierAssetFacts]] = {}
        # Content hashes whose runtime evidence was cut by a bound / whose resolution bases were
        # capped: each is reported once per run.
        self._frontier_truncated_hashes: set[str] = set()
        self._frontier_base_capped_hashes: set[str] = set()
        self._frontier_state = _FrontierState()
        # True while a dependency-frontier round downloads, normalizes and parses its new scripts:
        # the checkpoints those stages write then keep the whole job's scope.
        self._frontier_round_open = False
        self._asset_bodies = RemoteAssetBodies(config.performance.execution == "isolated")
        self._download_client: httpx.AsyncClient | None = None
        self._line_mappers: dict[str, LineMapper] = {}
        self._sourcemaps: dict[str, SourceMapInfo | SourceMapSnapshotReference] = {}
        # The `<script>.map` probe budget of the whole job: shared by every normalize call (the
        # collected scripts and each dependency-frontier round) and continued by a resumed run.
        self._sourcemap_probe_budget: UndeclaredSourceMapPolicy | None = None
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
        # Legacy execution: the authenticated artifact reference each in-memory parsed source map is
        # checkpointed as (stored once per map object); see `_checkpoint_sourcemaps`.
        self._checkpoint_sourcemap_references: dict[
            str, tuple[SourceMapInfo, SourceMapSnapshotReference]
        ] = {}
        # Checkpoints of this run that could not be stored (`_record_checkpoint_persistence_failure`).
        self._checkpoint_persistence_failures = 0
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
            self._finding_store = FindingStore(
                job_root, stream_reports=self.config.performance.execution == "isolated",
                **({
                    "report_package_max_bytes": self.config.performance.report_package_quota_mib * 1024 * 1024,
                } if self.config.performance.execution == "isolated"
                   and self.config.performance.report_package_enabled else {}),
            )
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

    @observe_remote_run
    @shares_workers
    async def run(
        self, seed_urls: list[str], *, retain_asset_bodies: bool = True,
    ) -> Report | JournalCommandReport:
        """
        Run the full analysis pipeline.

        Args:
            seed_urls: URLs to analyze

        Returns:
            Report with all findings
        """
        if type(retain_asset_bodies) is not bool:
            raise ValueError("retain_asset_bodies must be boolean")
        self.progress.started_at = datetime.now(timezone.utc)
        self._seed_urls = list(seed_urls)
        self._server_info.facts.seeds.update(filter(None, map(canonical_origin_identity, seed_urls)))
        bind_remote_identity(self.config, seed_urls)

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
                remote_terminal("collection", "started")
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
                    checkpoint.sourcemaps,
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
                remote_terminal("collection", "started")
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

            workers = current_worker_reserve()
            if workers is not None:
                workers.expect(sum(asset.size for asset in assets))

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
                await self._restore_checkpoint_mappings(checkpoint)
            else:
                partial_normalized_hashes = durable_normalized_hashes.difference(
                    self._resume_missing_asset_hashes,
                    self._resume_missing_normalized_hashes,
                )
                partial_normalized_hashes.intersection_update(
                    asset.content_hash for asset in assets
                )
                if checkpoint and partial_normalized_hashes:
                    await self._restore_checkpoint_mappings(checkpoint)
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
                    self._parse_summaries.pop(content_hash, None)
                self._resume_missing_ast_hashes.update(
                    unavailable_source_hashes
                )
                if self._resume_missing_ast_hashes:
                    await self._stage_parse(
                        assets,
                        set(self._parse_summaries)
                        if self.config.performance.execution == "isolated"
                        else set(self._parse_results),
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
            await self._collect_server_information(seed_urls)
            remote_collection_complete(self, assets)

            # Stage 5: Analyze
            invalid_resumed_analysis = bool(
                upstream_reexecuted
                or parse_reexecuted
                or self._resume_missing_asset_hashes
                or self._resume_missing_ast_hashes
            )
            grouped_resume_hashes = None
            grouped_source_checkpoint = None
            if (
                checkpoint is not None and self.config.performance.execution == "isolated"
                and supports_analysis_finding_journal(self._finding_store)
            ):
                from bundleInspector.core.remote_finding_groups import (
                    analysis_input_bindings,
                    raw_group_checkpoint,
                    reusable_group_hashes,
                )

                grouped_source_checkpoint = raw_group_checkpoint(checkpoint)
                if grouped_source_checkpoint is not None:
                    grouped_resume_hashes = reusable_group_hashes(
                        checkpoint, assets,
                        analysis_input_bindings(assets, self._line_mappers, self._sourcemaps),
                    )
                    if grouped_resume_hashes is not None:
                        grouped_resume_hashes.difference_update(
                            self._resume_missing_asset_hashes, self._resume_missing_normalized_hashes,
                        )
                        grouped_resume_hashes.intersection_update(
                            asset.content_hash for asset in assets if self._asset_parse_source_available(asset)
                        )
                    if grouped_resume_hashes != set(checkpoint.stage_state.get("analyze_complete_hashes", [])):
                        invalid_resumed_analysis = True
            if (
                checkpoint
                and self._stage_at_least(checkpoint.stage, PipelineStage.ANALYZE)
                and not invalid_resumed_analysis
            ):
                findings = await self._checkpoint_findings(checkpoint)
                self._findings = findings
            else:
                partial_findings = (
                    await self._checkpoint_findings(grouped_source_checkpoint)
                    if grouped_resume_hashes is not None and grouped_source_checkpoint is not None
                    else
                    await self._checkpoint_findings(checkpoint)
                    if checkpoint and not invalid_resumed_analysis
                    else []
                )
                if grouped_resume_hashes is not None:
                    analyzed_hashes = grouped_resume_hashes
                elif (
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
                if grouped_resume_hashes is None:
                    analyzed_hashes.difference_update(self._resume_missing_ast_hashes)
                if self._resume_rebuilt_ast_hashes:
                    from bundleInspector.core.remote_finding_groups import GROUPS_KEY

                    retained_findings = (
                        finding
                        for finding in partial_findings
                        if finding.evidence.file_hash not in self._resume_rebuilt_ast_hashes
                    )
                    if (
                        type(partial_findings) is JournalFindings
                        and checkpoint is not None and GROUPS_KEY in checkpoint.stage_state
                    ):
                        # Explicit origin groups are filtered inside analysis. A
                        # virtual source's evidence hash is not its owner hash.
                        pass
                    elif type(partial_findings) is JournalFindings:
                        assert self._finding_store is not None
                        journal = await self._finding_store.create_analysis_finding_journal(self.job_id)
                        retained = JournalFindings(journal)
                        await settled_io(retained.extend, retained_findings)
                        partial_findings = retained
                    else:
                        partial_findings = list(retained_findings)
                findings = await self._stage_analyze(
                    assets,
                    partial_findings if grouped_resume_hashes is not None or not invalid_resumed_analysis else None,
                    analyzed_hashes,
                )
                completed_analysis_hashes = set(
                    self._analyze_stage_state.get("analyze_complete_hashes", [])
                )
                if {asset.content_hash for asset in assets}.issubset(
                    completed_analysis_hashes
                ):
                    self._retry_barriers.discard(PipelineStage.NORMALIZE.value)
                    self._resolve_restored_retryable_stage(PipelineStage.ANALYZE.value)

            # The remaining stages work in this process and can use the memory of the workers.
            if workers is not None:
                await workers.close()

            # Stage 6: Correlate
            journal_postprocessing = (
                type(findings) is JournalFindings and self._journal_postprocessing_supported()
            )
            if type(findings) is JournalFindings and not journal_postprocessing:
                findings = await settled_io(list, findings)
                self._findings = findings
            graph = await self._stage_correlate(findings)
            if journal_postprocessing:
                findings = self._findings

            # Stage 7: Classify
            await self._stage_classify(findings, graph)
            if journal_postprocessing:
                findings = self._findings

            # Stage 8: Report
            report = await self._stage_report(
                seed_urls, assets, findings, graph,
                **({"retain_asset_bodies": False} if not retain_asset_bodies else {}),
            )

            self.progress.complete()
            return report

        except BaseException as e:
            if self.progress.current_stage in (PipelineStage.CRAWL, PipelineStage.DOWNLOAD):
                remote_terminal(
                    "collection",
                    "cancelled" if isinstance(e, (asyncio.CancelledError, KeyboardInterrupt)) else "failed",
                )
            self.progress.finish_observations(
                "cancelled" if isinstance(e, (asyncio.CancelledError, KeyboardInterrupt)) else "failed",
            )
            if not isinstance(e, Exception):
                raise
            logger.error("pipeline_error", error=str(e))
            raise

    async def _checkpoint_findings(
        self, checkpoint: PipelineCheckpoint,
    ) -> list[Finding] | JournalFindings:
        if checkpoint.schema_version in (3, 4):
            if self._finding_store is None:
                raise WorkerFailure("checkpoint_finding_store_unavailable")
            return await self._finding_store.get_checkpoint_findings(checkpoint)
        if supports_analysis_finding_journal(self._finding_store):
            journal = await self._finding_store.create_analysis_finding_journal(self.job_id)
            findings = JournalFindings(journal)
            await settled_io(findings.extend, _checkpoint_journal_records(checkpoint.findings))
            return findings
        return checkpoint.findings

    async def _load_checkpoint(self, seed_urls: list[str]) -> PipelineCheckpoint | None:
        """Load a pipeline checkpoint for the current job when resuming."""
        if not self.config.resume or not self._finding_store:
            return None

        try:
            if supports_analysis_finding_journal(self._finding_store):
                checkpoint = await self._finding_store.get_checkpoint(referenced_findings=True)
            else:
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
            self._cross_module_summaries.restore(checkpoint.stage_state.get(SUMMARY_STATE_KEY))
            self._module_export_summaries.restore(checkpoint.stage_state.get(MODULE_EXPORT_STATE_KEY))
            self._server_info.restore(checkpoint.stage_state.get(SERVER_INFO_STATE_KEY))
            frontier_by_phase: dict[str | None, bool] = {}
            restored_issues = normalize_collector_terminal_issues(
                self._checkpoint_completeness_issues(checkpoint)
            )
            for issue in restored_issues:
                if issue.code == SERVER_INFO_NOTE_CODE:
                    continue  # rebuilt from the state (`_build_completeness`)
                if issue.code == BYPASS_NOTE_CODE:
                    # The note is rebuilt from the ledger (`_build_completeness`); its stored
                    # counters become the ledger's baseline instead of a second note.
                    self._bypass_ledger.restore(issue.details)
                    continue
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
                raw_groups = None
                if (
                    self.config.performance.execution == "isolated"
                    and supports_analysis_finding_journal(self._finding_store)
                ):
                    from bundleInspector.core.remote_finding_groups import raw_group_checkpoint

                    # Finalization may have replaced the public finding pages.
                    # The native reader authenticates these original pages
                    # before run reuses any group.
                    raw_groups = raw_group_checkpoint(checkpoint)
                resumed_state = dict(checkpoint.stage_state)
                resumed_findings = list(checkpoint.findings)
                resumed_blocks = list(checkpoint.finding_blocks)
                if PipelineStage.NORMALIZE.value in active_retryable_stages:
                    resumed_state["normalize_complete_hashes"] = []
                    resumed_state["analyze_complete_hashes"] = []
                    resumed_findings = []
                    resumed_blocks = []
                if PipelineStage.PARSE.value in active_retryable_stages:
                    resumed_state["parse_complete_hashes"] = []
                    resumed_state["analyze_complete_hashes"] = []
                    resumed_findings = []
                    resumed_blocks = []
                if PipelineStage.ANALYZE.value in active_retryable_stages:
                    resumed_state["analyze_complete_hashes"] = []
                    resumed_findings = []
                    resumed_blocks = []
                if active_retryable_stages.intersection({
                    PipelineStage.NORMALIZE.value, PipelineStage.PARSE.value, PipelineStage.ANALYZE.value,
                }):
                    from bundleInspector.core.remote_finding_groups import GROUPS_KEY

                    if raw_groups is None:
                        resumed_state.pop(GROUPS_KEY, None)
                if raw_groups is not None:
                    resumed_state["analyze_complete_hashes"] = list(
                        checkpoint.stage_state.get("analyze_complete_hashes", [])
                    )
                    resumed_findings = []
                    resumed_blocks = list(raw_groups.finding_blocks)
                checkpoint = checkpoint.model_copy(
                    update={
                        "schema_version": 3 if raw_groups is not None or checkpoint.schema_version == 4 else checkpoint.schema_version,
                        "stage": effective_stage,
                        "stage_state": resumed_state,
                        "findings": resumed_findings,
                        "finding_blocks": resumed_blocks,
                        "terminal_analysis_snapshot": None,
                    },
                    deep=True,
                )
            if (
                checkpoint.findings
                and supports_analysis_finding_journal(self._finding_store)
            ):
                journal = await self._finding_store.create_analysis_finding_journal(self.job_id)
                restored_findings = JournalFindings(journal)
                await settled_io(restored_findings.extend, _checkpoint_journal_records(checkpoint.findings))
                checkpoint = checkpoint.model_copy(update={
                    "schema_version": 3, "findings": [],
                    "finding_blocks": list(restored_findings.blocks),
                    # This load selected the analysis pipeline. Keep the old
                    # terminal checkpoint durable until its replacement commits.
                    "terminal_analysis_snapshot": None,
                })
            checkpoint = self._reconcile_unscoped_checkpoint(checkpoint)
            self._checkpoint_snapshot = checkpoint
            generation = checkpoint.stage_state.get("remote_checkpoint_generation")
            if type(generation) is int and 0 <= generation < 2**63:
                record_local_checkpoint(generation)
            return checkpoint
        return None

    def _reconcile_unscoped_checkpoint(self, checkpoint: PipelineCheckpoint) -> PipelineCheckpoint:
        """Make a checkpoint written before checkpoints were job-scoped safe to resume.

        The earlier dependency frontier checkpointed each round's download / normalize / parse
        stages with only the round's scripts and kept claiming the job's highest stage. Such a
        checkpoint may omit assets the job already had - resuming it would silently drop them and
        every finding of theirs - name assets a stage never processed, or leave references of the
        round undownloaded while claiming the download complete. Its own records show which: the
        stage is lowered to the first one it cannot vouch for, so the ordinary resume path re-runs
        exactly that work, and when it names assets it does not list, every reference that no
        restored asset covers is collected again. A job-scoped checkpoint is returned unchanged.
        """
        state = checkpoint.stage_state
        if state.get(_JOB_SCOPED_CHECKPOINT_KEY) == _JOB_SCOPED_CHECKPOINT_VERSION:
            return checkpoint
        listed = set(checkpoint.asset_hashes)
        normalized = _checkpoint_hash_set(state.get("normalize_complete_hashes"))
        parsed = _checkpoint_hash_set(state.get("parse_complete_hashes"))
        unlisted = (
            normalized | parsed | set(checkpoint.line_mappers) | set(checkpoint.sourcemaps)
        ) - listed
        ref_keys, legacy_urls = self._split_download_completion_tokens(
            self._download_completion_tokens_from_state(state)
        )
        undownloaded = sum(
            1
            for ref in checkpoint.js_refs
            if self._download_ref_identity(ref) not in ref_keys and ref.url not in legacy_urls
        )
        stage = checkpoint.stage
        resume_stage = stage

        def lower_to(target: PipelineStage) -> None:
            nonlocal resume_stage
            if self._stage_index(resume_stage) > self._stage_index(target.value):
                resume_stage = target.value

        if unlisted or (undownloaded and self._stage_at_least(stage, PipelineStage.DOWNLOAD)):
            lower_to(PipelineStage.CRAWL)
        if (
            self._stage_at_least(stage, PipelineStage.NORMALIZE)
            and "normalize_complete_hashes" in state
            and not listed <= normalized
        ):
            lower_to(PipelineStage.DOWNLOAD)
        if (
            self._stage_at_least(stage, PipelineStage.PARSE)
            and "parse_complete_hashes" in state
            and not listed <= parsed
        ):
            lower_to(PipelineStage.NORMALIZE)
        if resume_stage == stage and not unlisted:
            return checkpoint
        repaired_state = dict(state)
        if unlisted:
            # Assets are missing from the list, so their references' completion marks are no
            # proof any more: a reference no restored asset covers is downloaded again.
            for key in (
                _DOWNLOAD_REF_KEYS_VERSION_STATE_KEY,
                _DOWNLOAD_REF_KEYS_STATE_KEY,
                "download_complete_urls",
            ):
                repaired_state.pop(key, None)
        logger.warning(
            "checkpoint_scope_reconciled",
            job_id=self.job_id,
            stage=stage,
            resume_stage=resume_stage,
            unlisted_assets=len(unlisted),
            undownloaded_references=undownloaded,
        )
        return checkpoint.model_copy(
            update={"stage": resume_stage, "stage_state": repaired_state},
            deep=True,
        )

    async def _store_checkpoint(
        self,
        stage: PipelineStage | str,
        seed_urls: list[str],
        js_refs: list[JSReference] | None = None,
        assets: list[JSAsset] | None = None,
        findings: Sequence[Finding] | None = None,
        stage_state: dict[str, Any] | None = None,
        terminal_analysis_snapshot: (
            TerminalAnalysisPublicationSnapshotV1 | TerminalAnalysisPublicationSnapshotV2 | None
        ) = None,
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
        findings: Sequence[Finding] | None = None,
        stage_state: dict[str, Any] | None = None,
        terminal_analysis_snapshot: (
            TerminalAnalysisPublicationSnapshotV1 | TerminalAnalysisPublicationSnapshotV2 | None
        ) = None,
    ) -> None:
        """Persist a stage checkpoint for later resume."""
        if not self._finding_store:
            return

        requested_stage = stage.value if isinstance(stage, PipelineStage) else str(stage)
        stage_value = self._effective_checkpoint_stage(requested_stage)
        previous = self._checkpoint_snapshot
        # Inside a dependency-frontier round the download / normalize / parse stages run again for
        # the round's new scripts only, and they checkpoint while they run. Such a checkpoint must
        # still describe the whole job: every earlier asset stays listed, the normalize / parse
        # completion keys accumulate, and the stage is the one the round's scripts reached - every
        # earlier asset is past it - instead of the job's highest stage so far.
        frontier_round = self._frontier_round_open and previous is not None
        if previous and not frontier_round:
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
            if frontier_round:
                assert previous is not None
                for key in _CUMULATIVE_COMPLETION_KEYS:
                    if key in stage_state:
                        merged_state[key] = sorted(
                            _checkpoint_hash_set(previous.stage_state.get(key))
                            | _checkpoint_hash_set(stage_state[key])
                        )
        merged_state[_JOB_SCOPED_CHECKPOINT_KEY] = _JOB_SCOPED_CHECKPOINT_VERSION
        previous_generation = previous.stage_state.get("remote_checkpoint_generation") if previous else 0
        generation = (
            previous_generation + 1
            if type(previous_generation) is int and 0 <= previous_generation < 2**63 - 1
            else None
        )
        merged_state["remote_checkpoint_generation"] = generation
        merged_state[_RUNTIME_CHECKPOINT_KEY] = self._build_runtime_checkpoint_state()
        if len(self._cross_module_summaries):
            merged_state[SUMMARY_STATE_KEY] = self._cross_module_summaries.to_state()
        else:
            merged_state.pop(SUMMARY_STATE_KEY, None)
        server_info_state = self._server_info.to_state()
        if server_info_state is not None:
            merged_state[SERVER_INFO_STATE_KEY] = server_info_state
        else:
            merged_state.pop(SERVER_INFO_STATE_KEY, None)
        if len(self._module_export_summaries):
            merged_state[MODULE_EXPORT_STATE_KEY] = self._module_export_summaries.to_state()
        else:
            merged_state.pop(MODULE_EXPORT_STATE_KEY, None)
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

        # Terminal report inputs use public cap names and may combine several
        # private loss groups. Retain their original bounded identities only in
        # the encrypted checkpoint, so replay can replace/deduplicate each group.
        merged_state.pop(_CAP_ISSUES_CHECKPOINT_KEY, None)
        if terminal_analysis_snapshot is not None:
            cap_issues = [
                issue for issue in self._completeness_issues
                if self._collector_cap_fan_in_metrics(issue) is not None
            ]
            if cap_issues and len(cap_issues) <= _MAX_CAP_LOSS_LEDGER_ENTRIES:
                merged_state[_CAP_ISSUES_CHECKPOINT_KEY] = {
                    "version": 1,
                    "issues": [issue.model_dump(mode="json") for issue in cap_issues],
                }

        checkpoint_refs = await self._seal_reference_bodies(
            list(js_refs) if js_refs is not None
            else list(previous.js_refs) if previous else []
        )
        finding_blocks = (
            list(findings.blocks) if type(findings) is JournalFindings
            else list(previous.finding_blocks) if findings is None and previous else []
        )
        terminal_referenced = type(terminal_analysis_snapshot) is TerminalAnalysisPublicationSnapshotV2
        if type(terminal_analysis_snapshot) is TerminalAnalysisPublicationSnapshotV2:
            finding_blocks = list(terminal_analysis_snapshot.finding_blocks)
        elif type(terminal_analysis_snapshot) is TerminalAnalysisPublicationSnapshotV1:
            finding_blocks = []
            findings = list(terminal_analysis_snapshot.findings)
        checkpoint = PipelineCheckpoint(
            schema_version=4 if terminal_referenced else 3 if finding_blocks else 2,
            job_id=self.job_id,
            seed_urls=seed_urls,
            stage=stage_value,
            js_refs=checkpoint_refs,
            asset_hashes=(
                self._checkpoint_asset_hashes(assets, previous if frontier_round else None)
                if assets is not None
                else list(previous.asset_hashes) if previous else []
            ),
            line_mappers={
                content_hash: mapper.to_dict()
                for content_hash, mapper in self._line_mappers.items()
            },
            sourcemaps=await self._checkpoint_sourcemaps(assets),
            finding_blocks=finding_blocks,
            findings=([] if terminal_referenced or finding_blocks else list(findings) if findings is not None
                      else list(previous.findings) if previous else []),
            stage_state=build_stage_state_with_resume_signature(
                merged_state,
                self._resume_signature,
            ),
            completeness=(
                terminal_analysis_snapshot.completeness.model_copy(deep=True)
                if terminal_analysis_snapshot is not None else self._build_completeness()
            ),
            terminal_analysis_snapshot=terminal_analysis_snapshot,
        )

        try:
            with remote_checkpoint(generation):
                await self._finding_store.store_checkpoint(checkpoint)
        except (AtomicCommitError, UnsafePathError):
            # The store's own integrity contract (as for the report): never continue past it.
            raise
        except Exception as error:
            # A checkpoint that cannot be stored (for example one over the checkpoint envelope
            # limit) costs resumability, never the scan (R4-01): the stored checkpoint stays the
            # resume point, the scan continues, and its report discloses the loss. The unstored
            # checkpoint still becomes the in-memory snapshot below: every later checkpoint merges
            # its refs, assets, findings and stage state from it, exactly as after a stored one, so
            # the next checkpoint that can be stored is complete and consistent. Its generation is
            # the durable one: durable generations advance only with a stored checkpoint.
            self._record_checkpoint_persistence_failure(stage_value, error)
            checkpoint = checkpoint.model_copy(update={"stage_state": {
                **checkpoint.stage_state, "remote_checkpoint_generation": previous_generation,
            }})
        self._checkpoint_snapshot = checkpoint

    def _journal_postprocessing_supported(self) -> bool:
        """Whether correlation and classification run on journal rows (native collaborators)."""
        return _supports_journal_collaborators(self.correlator, self.classifier) and all(
            getattr(getattr(self, name), "__func__", None) is expected
            for name, expected in _JOURNAL_STAGE_PINS
        )

    def _journal_later_copies(self) -> int:
        """The full copies of the analysis findings the stages after analysis always write into the
        analysis journal: correlation and classification (journal postprocessing) and finalization
        (journal finalization). Conditional copies (dormant-endpoint annotation, the report-budget
        fit, presentation-only re-finalization, the strict terminal copy) are not counted."""
        from bundleInspector.core import report_finalizer as finalization
        from bundleInspector.core.journal_report import supports_journal_report_finalization

        if not self._journal_postprocessing_supported():
            return 0
        return 2 + int(
            finalize_report is finalization.finalize_report and supports_journal_report_finalization()
        )

    def _record_checkpoint_persistence_failure(self, stage: str, error: Exception) -> None:
        from bundleInspector.storage.analysis_finding_journal import AnalysisFindingLimitError
        from bundleInspector.storage.report_record_spool import SpoolLimitError

        self._checkpoint_persistence_failures += 1
        # Over the checkpoint envelope limit, or a terminal record over the record limit or a quota.
        size_limit = isinstance(error, (CheckpointSizeLimitError, SpoolLimitError, AnalysisFindingLimitError))
        logger.warning(
            "checkpoint_store_error",
            job_id=self.job_id,
            stage=stage,
            error_type=type(error).__name__,
        )
        # The identity of the failure (its type, never its message); a merged issue keeps the first.
        details: dict[str, Any] = {
            "reason": "size_limit" if size_limit else "store_error",
            "error_type": type(error).__name__,
        }
        if isinstance(error, CheckpointSizeLimitError):
            details["envelope_bytes"] = error.envelope_bytes
            details["max_bytes"] = error.max_bytes
        self._add_completeness_issue(
            code=CHECKPOINT_PERSISTENCE_FAILED_CODE,
            # A crawl-progress checkpoint has no completed stage yet ("").
            stage=stage or PipelineStage.CRAWL.value,
            message=_CHECKPOINT_PERSISTENCE_FAILED_MESSAGE,
            affected_count=1,
            details=details,
        )

    async def _checkpoint_sourcemaps(
        self, assets: Sequence[JSAsset] | None,
    ) -> dict[str, dict[str, Any]]:
        """The checkpoint form of the parsed source maps (R4-01).

        Isolated execution already checkpoints each parsed map as a `SourceMapSnapshotReference`
        (sha256 digest and size of an encrypted, authenticated artifact). Legacy execution keeps
        parsed maps in memory and used to embed each one - its raw text and every original source,
        so each map about twice - in every checkpoint. It now checkpoints the same reference: the
        artifact is written once per map object and verified on resume. A map that cannot be
        stored as an artifact (or whose asset is unknown) stays inline, as before.
        """
        if self._asset_bodies.enabled or self._artifact_store is None:
            return {content_hash: sourcemap.to_dict() for content_hash, sourcemap in self._sourcemaps.items()}
        by_hash: dict[str, JSAsset] = {}
        for asset in (*self._assets, *(assets or ())):
            if asset.content_hash:
                by_hash.setdefault(asset.content_hash, asset)
        result: dict[str, dict[str, Any]] = {}
        for content_hash, sourcemap in self._sourcemaps.items():
            owner = by_hash.get(content_hash)
            reference = (
                await self._legacy_sourcemap_reference(owner, sourcemap)
                if type(sourcemap) is SourceMapInfo and owner is not None else None
            )
            result[content_hash] = reference.to_dict() if reference is not None else sourcemap.to_dict()
        for content_hash in self._checkpoint_sourcemap_references.keys() - self._sourcemaps.keys():
            del self._checkpoint_sourcemap_references[content_hash]
        return result

    async def _legacy_sourcemap_reference(
        self, asset: JSAsset, sourcemap: SourceMapInfo,
    ) -> SourceMapSnapshotReference | None:
        cached = self._checkpoint_sourcemap_references.get(asset.content_hash)
        if cached is not None and cached[0] is sourcemap and cached[1].asset_id == asset.id:
            return cached[1]
        assert self._artifact_store is not None
        try:
            reference = await SourceMapSnapshotReference.store(self._artifact_store, asset, sourcemap)
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception as error:
            logger.warning(
                "checkpoint_sourcemap_reference_error",
                job_id=self.job_id,
                error_type=type(error).__name__,
            )
            return None
        self._checkpoint_sourcemap_references[asset.content_hash] = (sourcemap, reference)
        return reference

    @staticmethod
    def _checkpoint_asset_hashes(
        assets: Sequence[JSAsset],
        job_checkpoint: PipelineCheckpoint | None,
    ) -> list[str]:
        """The asset list of a checkpoint; ``job_checkpoint`` keeps every asset it already names.

        Inside a dependency-frontier round the normalize / parse stages name only the round's
        scripts, so their checkpoints keep the job's assets (previous order first, no duplicates).
        """
        hashes = [asset.content_hash for asset in assets if asset.content_hash]
        if job_checkpoint is None:
            return hashes
        return list(dict.fromkeys([*job_checkpoint.asset_hashes, *hashes]))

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
        # CMP-01, exactly as the local CLI merge (`cli._add_issue`): a merged issue preserves
        # coverage only when every merged occurrence did, so remote, isolated and local paths
        # classify the same occurrences identically. Applies to every merge branch below.
        if (
            existing.details.get(COVERAGE_PRESERVED_KEY) is True
            and not merge_coverage_preserved(existing.details, issue.details)
        ):
            existing.details[COVERAGE_PRESERVED_KEY] = False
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
        if (
            not isinstance(raw_url, str)
            or len(raw_url) > _MAX_COLLECTOR_IDENTITY_CHARS
            or not isinstance(raw_reason, str)
            or len(raw_reason) > _MAX_COLLECTOR_RAW_CODE_CHARS
        ):
            return None
        if name == "retryable_failures":
            return {
                "phase": phase,
                "status": bounded_status,
                "_fingerprint": self._collector_telemetry_fingerprint(
                    name,
                    raw_phase,
                    raw_url,
                    raw_reason,
                    str(bounded_status),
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
                "_fingerprint": self._collector_telemetry_fingerprint(
                    name,
                    raw_phase,
                    raw_url,
                    raw_reason,
                    str(bounded_status),
                    raw_code,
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
                record.get("_fingerprint"),
            )
        if name == "terminal_failures":
            return (
                record.get("code"),
                record.get("phase"),
                record.get("status"),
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

    def _checkpoint_completeness_issues(
        self, checkpoint: PipelineCheckpoint,
    ) -> list[CompletenessIssue]:
        """Recover private cap identities only when their public totals agree."""
        from bundleInspector.core.report_finalizer import normalize_report_completeness_issues

        original = checkpoint.completeness.issues
        payload = checkpoint.stage_state.get(_CAP_ISSUES_CHECKPOINT_KEY)
        if (
            type(payload) is not dict or set(payload) != {"version", "issues"}
            or type(payload.get("version")) is not int or payload["version"] != 1
            or type(payload.get("issues")) is not list
            or not 0 < len(payload["issues"]) <= _MAX_CAP_LOSS_LEDGER_ENTRIES
        ):
            return original
        private: list[CompletenessIssue] = []
        identities: set[tuple] = set()
        for raw in payload["issues"]:
            if type(raw) is not dict or set(raw) != set(CompletenessIssue.model_fields):
                return original
            try:
                issue = CompletenessIssue.model_validate(raw, strict=True)
            except ValueError:
                return original
            identity = self._completeness_issue_key(issue)
            if (
                identity in identities or not self._valid_canonical_cap_code(issue.code)
                or self._collector_cap_fan_in_metrics(issue) is None
            ):
                return original
            identities.add(identity)
            private.append(issue)
        remaining = normalize_report_completeness_issues(original)
        for projected in normalize_report_completeness_issues(private):
            try:
                remaining.remove(projected)
            except ValueError:
                # A stale or malformed auxiliary record cannot remove any
                # observed loss or lower the authenticated checkpoint totals.
                return original
        return [*private, *remaining]

    def _fold_journal_degradation(self) -> bool:
        """Add the issues for findings the analysis journal stored by R2-01b's rule (record limit)
        since the last fold; return whether there were any."""
        from bundleInspector.core.report_budget import journal_degradation_issues
        from bundleInspector.storage.analysis_finding_journal import AnalysisFindingDegradation

        drain = getattr(self._finding_store, "drain_analysis_finding_degradation", None)
        degradation = drain() if callable(drain) else None
        if type(degradation) is not AnalysisFindingDegradation:
            return False
        for issue in journal_degradation_issues(degradation):
            self._add_completeness_issue(**issue)
        return True

    async def _collect_server_information(self, seed_urls: list[str]) -> None:
        """Run the opted-in probes; without them nothing is sent and nothing is written.

        They come after the collection, so what they provoke cannot cost the scan a script. Only a
        storage-integrity failure ends the scan; everything else costs server information.
        """
        state = self._server_info
        if not state.enabled or not state.probe_groups:
            return
        from bundleInspector.core.server_info.probes.plan import ProbeRunner, ServerProbeCache

        async def save() -> None:
            await self._store_checkpoint(PipelineStage.PARSE, seed_urls)

        state.incomplete.discard("probe_deadline")  # a resumed scan has its own time
        runner = ProbeRunner(
            state, scope=lambda: self.scope, limiter=lambda: self.rate_limiter,
            user_agent=self.config.crawler.user_agent, cache=self.server_probe_cache or ServerProbeCache(), save=save,
            excluded=self.config.crawler.page_host_excluded, requests=self._observed_requests,
            progress=self.progress.set_detail,
        )
        try:
            await asyncio.wait_for(runner.run(), state.config.probe_deadline_s)
        except (AtomicCommitError, UnsafePathError):
            raise
        except asyncio.CancelledError:
            # The scan is being ended. What was sent stays known, so a resumed scan does not send it again.
            try:
                await save()
            except Exception as error:
                logger.warning("server_probes_not_saved", error_type=type(error).__name__)
            raise
        except asyncio.TimeoutError:
            state.mark_incomplete("probe_deadline")
        except Exception as error:
            logger.warning("server_probes_failed", error_type=type(error).__name__)
            state.mark_incomplete("internal_error")
        await save()

    def _build_server_info(self) -> ServerInfoReport | None:
        """Judge the observed facts. A failure costs this field only."""
        if not self._server_info.enabled:
            return None
        try:
            report = build_server_info(self._server_info)
        except Exception as error:
            logger.warning("server_info_report_error", error_type=type(error).__name__)
            self._server_info.mark_incomplete("internal_error")
            return ServerInfoReport(state="partial", reason_code="internal_error")
        if report is not None:
            self._server_info.note_report(report)
        return report

    def _build_completeness(self) -> AnalysisCompleteness:
        self._fold_journal_degradation()
        issues = list(self._completeness_issues)
        # F-05 §12.2: what the first-party policy let through, summed with the counters a resumed
        # checkpoint stored (the ledger holds them as its baseline, never added twice).
        bypass_details = self._bypass_ledger.note_details()
        if bypass_details is not None:
            issues.append(CompletenessIssue(
                code=BYPASS_NOTE_CODE,
                stage=PipelineStage.CRAWL.value,
                message="First-party assets were collected beyond the default limits",
                retryable=False,
                affected_count=1,
                details=bypass_details,
            ))
        server_info_details = self._server_info.note_details()
        if server_info_details is not None:
            issues.append(CompletenessIssue(
                code=SERVER_INFO_NOTE_CODE,
                stage="collect",
                message="Server information was collected only in part",
                retryable=False,
                affected_count=1,
                details=server_info_details,
            ))
        return AnalysisCompleteness(
            # The confidence-threshold note informs; it makes no analysis partial (R3-06).
            status=(CompletenessStatus.PARTIAL if status_issues(issues) else CompletenessStatus.COMPLETE),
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
            code, message = analysis_event_issue(event)
            self._add_completeness_issue(
                code=code,
                stage=PipelineStage.ANALYZE.value,
                message=message,
                affected_count=1,
                details=event,
            )

    async def _restore_checkpoint_mappings(self, checkpoint: PipelineCheckpoint) -> None:
        """Restore line mappers and source maps from a checkpoint."""
        self._line_mappers = {
            content_hash: LineMapper.from_dict(data)
            for content_hash, data in checkpoint.line_mappers.items()
        }
        self._sourcemaps = {
            content_hash: (
                SourceMapSnapshotReference.from_dict(data)
                if "bundleinspector_snapshot" in data else SourceMapInfo.from_dict(data)
            )
            for content_hash, data in checkpoint.sourcemaps.items()
        }
        if self._artifact_store is not None:
            for asset in self._assets:
                parsed = self._sourcemaps.get(asset.content_hash)
                if self._asset_bodies.enabled and isinstance(parsed, SourceMapInfo):
                    try:
                        reference = await SourceMapSnapshotReference.store(
                            self._artifact_store, asset, parsed,
                        )
                    except (AtomicCommitError, UnsafePathError, MemoryError):
                        raise
                    except Exception:
                        # Old full-map checkpoints remain usable if offloading fails.
                        continue
                    self._sourcemaps[asset.content_hash] = reference
                    checkpoint.sourcemaps[asset.content_hash] = reference.to_dict()
                elif not self._asset_bodies.enabled and type(parsed) is SourceMapSnapshotReference:
                    try:
                        loaded = await parsed.load(self._artifact_store, asset)
                        self._sourcemaps[asset.content_hash] = loaded
                        # The artifact already holds this map: later checkpoints reuse it.
                        self._checkpoint_sourcemap_references[asset.content_hash] = (loaded, parsed)
                    except SourceMapUnavailable:
                        # `_restore_assets` verified this artifact and replays normalization when
                        # it is unusable; one that became unusable since is reported, as isolated
                        # execution reports an unavailable map, instead of being analyzed silently
                        # without its map.
                        self._sourcemaps.pop(asset.content_hash, None)
                        if asset.content_hash not in self._resume_missing_normalized_hashes:
                            self._add_completeness_issue(
                                code="asset_sourcemap_unavailable",
                                stage=PipelineStage.NORMALIZE.value,
                                message="A stored source map is unavailable", retryable=True,
                                affected_count=1,
                            )
            if not self._asset_bodies.enabled:
                # Legacy analysis takes parsed maps only. A reference whose asset was not restored
                # cannot be loaded (it is bound to that asset); if the asset is collected again,
                # its normalization rebuilds the map.
                for content_hash in [
                    content_hash for content_hash, parsed in self._sourcemaps.items()
                    if type(parsed) is SourceMapSnapshotReference
                ]:
                    del self._sourcemaps[content_hash]
            if (
                self._asset_bodies.enabled
                and supports_remote_sourcemap_worker(self._artifact_store, SourceMapResolver())
            ):
                await validate_restored_sourcemaps(self)

    async def _restore_assets(
        self,
        asset_hashes: list[str],
        normalized_hashes: set[str] | None = None,
        sourcemaps: Mapping[str, Any] | None = None,
    ) -> list[JSAsset]:
        """Restore only assets whose durable metadata and required source still exist.

        `sourcemaps` is the checkpoint's parsed-map table: in legacy execution an asset whose map
        it references by an artifact that is no longer intact is marked for normalization replay.
        """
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
                        asset.normalized_hash = None
                    else:
                        content = normalized_content
                elif not normalized_is_durable:
                    # Failed normalization may have persisted newer metadata
                    # without its completion marker. The bytes being replayed
                    # are raw, so neither the normalized digest nor its size
                    # can authorize a worker input or an offloaded reference.
                    asset.normalized_hash = None
                asset.content = content
                asset.size = len(content)
            if asset.sourcemap_hash:
                sourcemap_content = await self._artifact_store.get_sourcemap(
                    content_hash,
                    asset.sourcemap_hash,
                )
                if sourcemap_content is not None:
                    asset.sourcemap_content = sourcemap_content
                elif self._asset_bodies.enabled:
                    self._resume_missing_normalized_hashes.add(content_hash)
                    self._retry_barriers.add(PipelineStage.DOWNLOAD.value)
                    self._add_completeness_issue(
                        code="asset_sourcemap_unavailable", stage=PipelineStage.NORMALIZE.value,
                        message="A stored source map is unavailable", retryable=True,
                        affected_count=1,
                    )
            if (
                not self._asset_bodies.enabled and sourcemaps is not None
                and not await self._legacy_sourcemap_snapshot_usable(asset, sourcemaps.get(content_hash))
            ):
                # The checkpoint references this asset's parsed map by artifact; without a usable
                # artifact its normalization is replayed (it rebuilds the map), nothing is lost.
                self._resume_missing_normalized_hashes.add(content_hash)
            assets.append(asset)
            if (
                self._asset_bodies.enabled and self._asset_parse_source_available(asset)
                and len(asset.content) == asset.size
            ):
                await self._asset_bodies.release(asset, self._artifact_store, self._sourcemaps)

        self._assets = assets
        return assets

    async def _legacy_sourcemap_snapshot_usable(self, asset: JSAsset, data: object) -> bool:
        """Whether the checkpointed source-map artifact of a legacy asset (if any) is intact."""
        if not isinstance(data, dict) or "bundleinspector_snapshot" not in data:
            return True
        if self._artifact_store is None:
            return False
        try:
            reference = SourceMapSnapshotReference.from_dict(data)
            await reference.verify_content(self._artifact_store, asset)
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception:
            return False
        return True

    async def _restore_parse_results(
        self,
        assets: list[JSAsset],
        allowed_hashes: set[str] | None = None,
    ) -> None:
        """Restore cached ASTs and remember every legacy claim that needs source reconstruction."""
        if self.config.performance.execution == "isolated":
            await restore_remote_parse_results(self, assets, allowed_hashes)
            return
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
                "schema_version": checkpoint.schema_version if checkpoint.schema_version in (3, 4) else 2,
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
                if status_issues(issues)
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
                "schema_version": 2 if checkpoint.schema_version == 4 else checkpoint.schema_version,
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
                "finding_blocks": [],
                "stage_state": state,
                "completeness": self._checkpoint_completeness_after_body_failure(
                    checkpoint
                ),
                "terminal_analysis_snapshot": None,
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

    @property
    def _limits(self) -> CollectionLimitPolicy:
        """The F-05 limit policy of this scan, judged against its live scope and crawler config.

        Built on each use: the seed domains join the scope during `run`, and the shared ledger keeps
        the bypass counts of every view.
        """
        return CollectionLimitPolicy(
            self.config.crawler, self.scope, ledger=self._bypass_ledger,
        )

    def _body_limit_refusal(self, url: str, size: int) -> str | None:
        """Why a JavaScript body of ``size`` bytes at ``url`` is not collected, or None.

        The one decision every collection path makes (download, captured and spooled browser
        bodies): ``size`` above ``crawler.max_file_size`` for a bounded URL, ``storage_ceiling``
        above the storage ceiling for an unbounded one.
        """
        limits = self._limits
        if size <= limits.max_body_bytes(url):
            return None
        return "storage_ceiling" if limits.unbounded(url) else "size"

    def _accept_body_size(self, url: str, size: int) -> None:
        """Record an admitted unbounded body above the bounded limit for the summary note."""
        self._limits.record_body_size(url, size)

    async def _await_pacing(self, url: str) -> None:
        """The request spacing of ``url``: skipped (and counted) for an unbounded URL."""
        limits = self._limits
        if limits.paced(url):
            await self.rate_limiter.acquire(url)
        else:
            limits.record_bypass("unpaced", url, 1)

    def _bind_collector_limits(self, collector: _CollectorT) -> _CollectorT:
        """Give a collector this scan's limit policy (a collector double without the hook keeps
        its own behaviour)."""
        bind = getattr(collector, "bind_limit_policy", None)
        if callable(bind):
            bind(self._limits)
        bind = getattr(collector, "bind_response_observer", None)
        if callable(bind):
            bind(self._response_observer)
        return collector

    def _large_download_slot(self) -> asyncio.Semaphore:
        semaphore = self._large_download_semaphore
        if semaphore is None:
            semaphore = asyncio.Semaphore(LARGE_BODY_CONCURRENCY)
            self._large_download_semaphore = semaphore
        return semaphore

    def first_party_unbounded(self, url: str) -> bool:
        """Whether the asset at ``url`` is collected and analyzed without the policy limits.

        True for a first-party, in-scope http(s) URL while ``crawler.first_party_unbounded`` is
        on (F-05). The analysis layer asks this in the controller and carries the answer to its
        workers, which have no scope of their own.
        """
        return self._limits.unbounded(url)

    def _supplemental_source_limit(self, asset: JSAsset) -> int:
        """The supplemental source-map content budget of ``asset`` (F-05 §10)."""
        if self.first_party_unbounded(asset.url):
            return _MAX_FIRST_PARTY_SUPPLEMENTAL_SOURCE_BYTES
        return _MAX_SUPPLEMENTAL_SOURCE_BYTES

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
                "schema_version": 2 if checkpoint.schema_version == 4 else checkpoint.schema_version,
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
                "finding_blocks": [],
                "stage_state": state,
                "terminal_analysis_snapshot": None,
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

        is_safe, reason = is_url_safe(url)
        if not is_safe:
            if self.config.crawler.use_headless:
                self._note_runtime_observation_state("partial")
            logger.warning("seed_url_blocked", url=url[:100], reason=reason,
                           hint=url_block_hint(reason))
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
                        details={
                            "phase": phase_name,
                            "status": status or 0,
                            # F-05 §9.2: the server kept throttling after every directed retry.
                            **({"reason": "server_throttled"} if status in {429, 503} else {}),
                        },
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

        async def _run_contained_phase(
            phase_name: str,
            collector_factory: Callable[[], Any],
        ) -> None:
            """Run one HTTP collector phase; an exception it raises ends only that phase.

            The references it collected before raising are kept (``_run_phase`` already published
            them). An OS-level failure may pass on a later run: the phase stays incomplete for
            ``--resume`` (retryable). Any other exception is a fault of this input that a retry would
            repeat: terminal, so a resumed scan does not retry it forever.
            """
            try:
                await _run_phase(phase_name, collector_factory)
            except Exception as error:
                if phase_callback_failure is not None:
                    if error is phase_callback_failure:
                        raise
                    raise phase_callback_failure from error
                transient = isinstance(error, OSError)
                if transient:
                    self._incomplete_crawl_phases.setdefault(url, set()).add(phase_name)
                logger.warning(
                    "crawl_phase_error",
                    phase=phase_name,
                    error_type=type(error).__name__,
                )
                self._add_completeness_issue(
                    code=f"{phase_name}_crawl_failed",
                    stage=PipelineStage.CRAWL.value,
                    message=f"Crawl phase {phase_name!r} did not complete",
                    retryable=transient,
                    affected_count=1,
                    details={"phase": phase_name, "error_type": type(error).__name__},
                )

        await _run_contained_phase(
            "static",
            lambda: self._bind_collector_limits(static_cls(
                self.config.crawler,
                self.config.auth,
                flat_credential_origins=self._flat_credential_origins(),
                rate_limiter=self.rate_limiter,
                **self._collector_body_sink_kwargs(),
            )),
        )

        if self.config.crawler.use_headless:
            try:
                await _run_phase(
                    "headless",
                    lambda: self._bind_collector_limits(headless_cls(
                        self.config.crawler,
                        self.config.auth,
                        flat_credential_origins=self._flat_credential_origins(),
                        rate_limiter=self.rate_limiter,
                        **self._collector_body_sink_kwargs(),
                    )),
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

        await _run_contained_phase(
            "manifest",
            lambda: self._bind_collector_limits(ManifestCollector(
                self.config.crawler,
                self.config.auth,
                rate_limiter=self.rate_limiter,
            )),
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
        if max_files is not None and len(js_refs) > max_files:
            # DQ-I01: when the cap truncates, keep every fetched external/network ref ahead of the
            # extra in-page inline (#__bi_inline) refs, so inline capture can never DISPLACE a
            # previously-kept external asset (INV-01). Stable sort preserves order within each group.
            # F-05 §11: within each group, first-party in-scope refs are kept first (with
            # crawler.first_party_unbounded off every ref ranks the same, as before).
            limits = self._limits
            ordered_refs = sorted(
                js_refs,
                key=lambda r: (
                    self._ref_variant_identity(r)[0] == "inline",
                    limits.enabled and not limits.unbounded(r.url),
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
                max_connections=self.config.crawler.max_concurrent,
            ),
            trust_env=False,
            **response_hooks(self._response_observer, "download"),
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
                # resume: True on success or a PERMANENT skip (policy refusal / too-large), False on
                # a TRANSIENT failure (5xx / 429 / network) so --resume retries it instead of
                # silently dropping the asset and every finding it would have produced.
                # DQ-I01: inline <script> content is already in-page first-party JS -- there is no URL
                # to fetch, so synthesize the asset directly, bypassing the request-URL check, HTTP
                # GET, rate limiter and download semaphore. Terminal (never needs a resume retry).
                if ref.body_ref is not None:
                    async with download_semaphore:
                        try:
                            asset = await self._build_spooled_asset(ref)
                            self.progress.update(1)
                            return ref, asset, True
                        except _CapturedBodyRejected as rejected:
                            self.progress.update(0, failed=1)
                            self._skip_download(rejected.url, rejected.reason, size=rejected.size)
                            return ref, None, True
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
                    except _CapturedBodyRejected as rejected:
                        self.progress.update(0, failed=1)
                        self._skip_download(rejected.url, rejected.reason, size=rejected.size)
                        return ref, None, True
                    except Exception as exc:
                        logger.warning("captured_asset_build_failed", url=ref.url[:100], error=str(exc))
                        self.progress.update(0, failed=1)
                        return ref, None, True
                async with download_semaphore:
                    attempts = max(0, self.config.crawler.max_retries) + 1
                    for attempt in range(attempts):
                        try:
                            await self._await_pacing(ref.url)
                            downloaded_asset = await self._download_js(ref)
                            if downloaded_asset:
                                await self.rate_limiter.record_success(ref.url)
                                self.progress.update(1)
                            else:
                                self.progress.update(0, failed=1)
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
                                if status in {429, 503} and self._limits.unbounded(ref.url):
                                    self._limits.record_bypass("throttle_retry", ref.url, 1)
                                await asyncio.sleep(http_retry_delay(
                                    status, exc.response.headers.get("retry-after"), attempt,
                                    self.config.crawler.retry_delay,
                                ))
                                continue
                            self.progress.update(0, failed=1)
                            self._add_completeness_issue(
                                code="download_transient_failure",
                                stage=PipelineStage.DOWNLOAD.value,
                                message=f"JavaScript asset remained unavailable after {attempts} attempts",
                                retryable=True,
                                affected_count=1,
                                details={"status": status, "attempts": attempts, **(
                                    {"reason": "server_throttled"} if status in {429, 503} else {}
                                )},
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
            schedule = DurableCheckpointSchedule.for_performance(
                self.config.performance,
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
                for next_completed in asyncio.as_completed(tasks):
                    try:
                        completed_ref, result, terminal = await next_completed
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
        already in-page first-party JS, so the request-URL check, HTTP and rate limiting are
        correctly bypassed."""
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
        # The same decision, on the same URL, as a download of this script (F-05 §7.1): which
        # collection path delivered the body must not change whether it is analyzed.
        refusal = self._body_limit_refusal(ref.url, len(content))
        if refusal is not None:
            raise _CapturedBodyRejected(ref.url, refusal, len(content))
        self._accept_body_size(ref.url, len(content))
        safe_headers = self._persisted_response_headers(ref.headers)
        body, rewritten = await asyncio.to_thread(
            self._sanitized_received_body,
            content,
            safe_headers.get("content-type", ""),
        )
        asset = JSAsset(
            url=ref.url,
            content=body,
            size=len(body),
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
            is_first_party=self.scope.is_first_party(ref.url),
            headers=safe_headers,
            script_encoding=self._received_script_encoding(
                ref, safe_headers, rewritten=rewritten,
            ),
            status_code=ref.captured_status_code,
            etag=safe_headers.get("etag"),
            last_modified=safe_headers.get("last-modified"),
            provenance=self._provenance_entries_from_ref(ref),
        )
        asset.compute_hash()
        return asset

    def _sanitized_received_body(self, content: bytes, content_type: str) -> tuple[bytes, bool]:
        """``_sanitize_html_document_for_analysis`` and whether it rewrote the body (as UTF-8)."""
        sanitized = self._sanitize_html_document_for_analysis(content, content_type)
        return sanitized, sanitized is not content

    @staticmethod
    def _received_script_encoding(
        ref: JSReference,
        headers: Mapping[str, str],
        *,
        rewritten: bool,
    ) -> str | None:
        """The WHATWG encoding of a received script body without a BOM (FIX-RX3).

        The HTTP charset, else - for a classic script - the referring element's charset or its
        document's encoding (``JSReference.script_encoding``); module scripts (``type=module``,
        ``import()``, modulepreload) are UTF-8. A body the HTML sanitizer rewrote is UTF-8 text.
        """
        if rewritten:
            return None
        return resolve_script_encoding(
            headers.get("content-type"),
            element_encoding=ref.script_encoding,
            module=ref.module_script
            # Worker scripts (classic or module) and their imports are always UTF-8 decoded.
            or ref.method in (LoadMethod.DYNAMIC_IMPORT, LoadMethod.MODULE_PRELOAD, LoadMethod.WORKER),
        )

    @staticmethod
    def _persisted_response_headers(headers: Mapping[str, str]) -> dict[str, str]:
        """Keep the analysis-relevant, non-credential response headers of a script.

        ``SourceMap`` / ``X-SourceMap`` link a script to its map without a comment in the body;
        the link is kept (validated, under one canonical name) so source-map resolution can
        honor it - also after a resume, when only this metadata is restored.
        """
        persisted = {
            name.lower(): value
            for name, value in headers.items()
            if name.lower() in _PERSISTED_RESPONSE_HEADERS
        }
        reference = sourcemap_header_reference(headers)
        if reference is not None:
            persisted["sourcemap"] = reference
        return persisted

    @staticmethod
    def _provenance_from_ref(ref: JSReference) -> AssetProvenance:
        return AssetProvenance(
            url=ref.url,
            initiator=ref.initiator,
            load_context=ref.load_context,
            method=ref.method,
            document_base_url=ref.document_base_url,
        )

    def _provenance_entries_from_ref(self, ref: JSReference) -> list[AssetProvenance]:
        return merge_provenance([*ref.provenance, self._provenance_from_ref(ref)])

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
                canonical.provenance = merge_provenance(paths)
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
        existing.provenance = merge_provenance(provenance)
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

    @staticmethod
    @asynccontextmanager
    async def _entered_stream(context: Any, response: Any) -> AsyncIterator[Any]:
        """Exit an already entered response stream the way ``async with`` would have."""
        try:
            yield response
        except BaseException as error:
            if not await context.__aexit__(type(error), error, error.__traceback__):
                raise
        else:
            await context.__aexit__(None, None, None)

    def _skip_download(self, url: str, reason: str, *, size: int | None = None) -> None:
        """Report a JavaScript asset a collection policy refused, with its reason and URL.

        An unbounded (first-party) asset above the storage ceiling is reported as
        ``first_party_asset_storage_ceiling`` with its size; every other refusal is a
        ``download_policy_skip`` whose ``details.reason`` names the policy.
        """
        try:
            parsed = urlparse(url)
            location = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1],
                                       params="", query="", fragment="").geturl()[:2048]
        except ValueError:
            location = "[invalid URL]"
        if reason == "storage_ceiling":
            self._add_completeness_issue(
                code=STORAGE_CEILING_CODE, stage=PipelineStage.DOWNLOAD.value,
                message=f"First-party JavaScript exceeds the storage ceiling: {location}",
                affected_count=1,
                details={
                    "url": location, "reason": reason, "bytes": max(0, size or 0),
                    "limit": self._limits.storage_ceiling,
                },
            )
            return
        self._add_completeness_issue(
            code="download_policy_skip", stage=PipelineStage.DOWNLOAD.value,
            message=f"JavaScript download skipped ({reason}): {location}",
            affected_count=1, details={"url": location, "reason": reason},
        )

    def _refuse_download_body(self, url: str, size: int) -> None:
        """Report a received body that exceeds the body limit of its URL."""
        reason = self._body_limit_refusal(url, size) or "size"
        if reason == "size":
            logger.warning(
                "file_too_large",
                url=url[:100],
                limit_bytes=self.config.crawler.max_file_size,
                hint="raise crawler.max_file_size in --config to scan this asset",
            )
        else:
            logger.warning(
                "first_party_asset_storage_ceiling",
                url=url[:100],
                limit_bytes=self._limits.storage_ceiling,
            )
        self._skip_download(url, reason, size=size)

    async def _read_download_body(self, response: Any, url: str) -> bytes | None:
        """The decoded body of a final JavaScript response under its URL's body limit, or None.

        A bounded URL reads as it always has: ``crawler.max_file_size`` against the declared
        length, the streamed total and the whole-body fallback. An unbounded (first-party) URL is
        limited by the storage ceiling; its body is spooled to disk beyond
        ``LARGE_BODY_SPOOL_BYTES`` so the received bytes are held once, and at most
        ``LARGE_BODY_CONCURRENCY`` such large bodies are received at the same time.
        """
        limits = self._limits
        limit = limits.max_body_bytes(url)
        declared: int | None = None
        content_length = response.headers.get("content-length")
        if content_length:
            try:
                declared = int(content_length)
            except ValueError:
                declared = None
        if declared is not None and declared > limit:
            self._refuse_download_body(url, declared)
            return None
        if not hasattr(response, "aiter_bytes"):
            whole = await response.aread()
            if len(whole) > limit:
                self._refuse_download_body(url, len(whole))
                return None
            self._accept_body_size(url, len(whole))
            return bytes(whole)
        if not limits.unbounded(url):
            chunks: list[bytes] = []
            downloaded = 0
            async for chunk in response.aiter_bytes():
                downloaded += len(chunk)
                if downloaded > limit:
                    self._refuse_download_body(url, downloaded)
                    return None
                chunks.append(chunk)
            return b"".join(chunks)
        async with AsyncExitStack() as stack:
            large = False
            if declared is not None and declared > LARGE_BODY_SPOOL_BYTES:
                await stack.enter_async_context(self._large_download_slot())
                large = True
            spool = stack.enter_context(
                tempfile.SpooledTemporaryFile(
                    max_size=LARGE_BODY_SPOOL_BYTES,
                    dir=str(self.config.temp_dir) if self.config.temp_dir else None,
                )
            )
            downloaded = 0
            async for chunk in response.aiter_bytes():
                downloaded += len(chunk)
                if downloaded > limit:
                    self._refuse_download_body(url, downloaded)
                    return None
                if not large and downloaded > LARGE_BODY_SPOOL_BYTES:
                    await stack.enter_async_context(self._large_download_slot())
                    large = True
                spool.write(chunk)
            spool.seek(0)
            content = spool.read()
        self._accept_body_size(url, len(content))
        return content

    async def _download_js(self, ref: JSReference) -> JSAsset | None:
        """Download a JS file with per-hop scope / request-URL checks and origin-bound credentials."""
        try:
            client = self._download_client
            if not client:
                raise RuntimeError("Download client not initialized")
            current_url = ref.url
            chain = self._limits.redirect_chain(self.config.crawler.max_redirects)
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
                    self._skip_download(current_url, "scope")
                    return None
                is_safe, reason = is_url_safe(current_url)
                if not is_safe:
                    logger.warning(
                        "download_url_blocked",
                        url=current_url[:100],
                        reason=reason,
                        hint=url_block_hint(reason),
                    )
                    self._skip_download(current_url, "url_invalid")
                    return None
                refused = chain.admit(current_url)
                if refused:
                    self._skip_download(current_url, refused)
                    return None

                if redirect_count:
                    await self._await_pacing(current_url)
                request_headers = self._origin_bound_auth_headers(current_url)
                stream_context = (
                    client.stream("GET", current_url, headers=request_headers)
                    if request_headers
                    else client.stream("GET", current_url)
                )
                try:
                    response = await stream_context.__aenter__()
                except (httpx.InvalidURL, UnicodeError):
                    if not can_form_request(current_url, request_headers):
                        raise
                    # The request was formable, so httpx raised building the follow-up request
                    # of a redirect response (it does so even with redirects disabled): the
                    # target's Location names a host it cannot decode. Never fetchable either.
                    logger.warning("download_redirect_unformable", url=current_url[:100])
                    self._skip_download(current_url, "url_invalid")
                    return None
                async with self._entered_stream(stream_context, response):
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not self.config.crawler.follow_redirects or not location:
                            logger.warning("redirect_not_followed", url=current_url[:100])
                            self._skip_download(current_url, "redirect_not_followed")
                            return None
                        try:
                            current_url = urljoin(current_url, location)
                        except (TypeError, ValueError):
                            logger.warning("redirect_malformed", url=current_url[:100])
                            self._skip_download(current_url, "url_invalid")
                            return None
                        redirect_count += 1
                        continue

                    response.raise_for_status()
                    received = await self._read_download_body(response, current_url)
                    if received is None:
                        return None
                    content = received
                    observe_download(self._response_observer, response, current_url, len(received))
                    response_status = response.status_code
                    # Persist only analysis-relevant, non-credential response headers.
                    response_headers = self._persisted_response_headers(response.headers)
                    break

            # DQ-I05: if a JS-reference URL actually returned an HTML document (auth wall / login /
            # error page served with 200), strip its URL-bearing markup attributes (href/action/src)
            # before analysis so they are not mis-detected as API endpoints -- while KEEPING all
            # other content so embedded secrets (inline JS, __NEXT_DATA__ JSON, meta/data attrs) are
            # still scanned (INV-02). The helper body-sniffs and no-ops on real JS (even when
            # mislabeled text/html). The size LIMIT above applies to the full downloaded bytes.
            # Run off the event loop (like beautify): BeautifulSoup parsing of a
            # large HTML body + the secret-guard regex scan must not block the whole crawl.
            content, rewritten = await asyncio.to_thread(
                self._sanitized_received_body,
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
                script_encoding=self._received_script_encoding(
                    ref, response_headers, rewritten=rewritten,
                ),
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
        """Return the credentials configured for this request's exact origin, and nothing else.

        Every custom auth header is treated as sensitive. A redirect to another host, scheme or
        port therefore receives neither custom headers nor a cookie jar.

        The credentials are resolved **per origin**, not against the union of the run's seed
        origins: when a run collects several authenticated sites, site B must never be sent
        site A's session. ``auth.per_origin`` supplies one credential set per origin, and the
        run-wide flat credentials apply only to the origins recorded in
        ``_flat_credential_origins`` (see :meth:`AuthConfig.credentials_for`).
        """
        origin = self._origin(request_url)
        if origin is None:
            return {}
        credentials = self.config.auth.credentials_for(
            origin, fallback_origins=self._flat_credential_origins()
        )
        if credentials is None:
            return {}
        return origin_bound_auth_headers(
            request_url,
            {origin},
            credentials.get_auth_headers(),
            credentials.request_cookies(),
        )

    def _flat_credential_origins(self) -> frozenset[tuple[str, str, int]]:
        """Origins the run-wide flat credentials may be sent to.

        One distinct seed origin means the flat credentials unambiguously belong to it. With
        several distinct seed origins they cannot be attributed, so they are withheld unless the
        operator opted in by sharing them deliberately; the CLI refuses the ambiguous combination
        up front, and this is the matching enforcement on the request path.
        """
        seeds = tuple(self._seed_urls)
        cached = self._flat_credential_origin_cache
        if cached is not None and cached[0] == seeds:
            return cached[1]
        origins = {item for item in (self._origin(url) for url in seeds) if item}
        resolved = (
            frozenset(origins)
            if len(origins) <= 1 or self.config.auth.share_across_targets
            else frozenset()
        )
        self._flat_credential_origin_cache = (seeds, resolved)
        return resolved

    def _sourcemap_probe_policy(self) -> UndeclaredSourceMapPolicy:
        """The job's source-map probe budget, created by the run's first normalize call.

        A resumed run continues the ledger of its checkpoint (`_load_checkpoint` installed it as
        the snapshot every later checkpoint merges into), so the per-directory budget holds for
        the whole job rather than per normalize call or per process.
        """
        policy = self._sourcemap_probe_budget
        if policy is None:
            policy = UndeclaredSourceMapPolicy(self.config)
            snapshot = self._checkpoint_snapshot
            state = (
                snapshot.stage_state.get(SOURCEMAP_PROBE_LEDGER_STATE_KEY)
                if snapshot is not None else None
            )
            if state is not None and not policy.restore(state):
                # A ledger this version cannot read is not continued; the budget starts afresh.
                logger.warning("sourcemap_probe_ledger_invalid")
            self._sourcemap_probe_budget = policy
        return policy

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
        schedule = DurableCheckpointSchedule.for_performance(
            self.config.performance,
            observed_count=restored_count,
            durable_count=restored_count,
        )
        checkpoint_enabled = self._finding_store is not None
        pending_attempts = len(assets) - restored_count
        completed_attempts = 0

        # Header / conventional-sibling discovery for scripts without a directive spends the
        # job's probe budget. A script normalized (again) now replaces what an earlier
        # normalization of it recorded there.
        undeclared_maps = self._sourcemap_probe_policy()
        for asset in assets:
            if asset.content_hash not in processed:
                undeclared_maps.forget(asset)

        def normalize_stage_state() -> dict[str, Any]:
            state: dict[str, Any] = {"normalize_complete_hashes": sorted(processed)}
            # Only durably normalized scripts carry their probe outcomes into the checkpoint; any
            # other script is normalized again on resume and records its outcome anew.
            ledger = undeclared_maps.checkpoint_state(
                asset for asset in assets if asset.content_hash not in processed
            )
            if ledger is not None:
                state[SOURCEMAP_PROBE_LEDGER_STATE_KEY] = ledger
            return state

        sourcemap_resolver = SourceMapResolver(
            timeout=self.config.crawler.request_timeout,
            rate_limiter=self.rate_limiter,
            headers_for_url=self._origin_bound_auth_headers,
            is_allowed=self.scope.is_allowed,
            max_retries=self.config.crawler.max_retries,
            retry_delay=self.config.crawler.retry_delay,
            follow_redirects=self.config.crawler.follow_redirects,
            max_redirects=self.config.crawler.max_redirects,
            limits=self._limits,
        )
        bind_observer = getattr(sourcemap_resolver, "bind_response_observer", None)
        if callable(bind_observer):
            bind_observer(self._response_observer)
        await sourcemap_resolver.setup()
        # A resolver double that only implements the directive contract simply does not take
        # part in header / conventional-sibling discovery.
        resolve_map_reference = getattr(sourcemap_resolver, "resolve_reference", None)
        probe_map = getattr(sourcemap_resolver, "probe", None)
        unavailable_sources = False
        isolated = self.config.performance.execution == "isolated"
        prepared: dict[str, tuple[SourceReference, LineMapper]] = {}
        preparation_failed: set[str] = set()
        prepared_maps: dict[str, asyncio.Future[SlotOutcome]] = {}
        map_preparation_task: asyncio.Task[dict[str, SlotOutcome]] | None = None

        try:
            total_assets = len(assets)
            if isolated:
                pending = [asset for asset in assets if asset.content_hash not in processed]

                async def receive_normalized(outcome: SlotOutcome) -> bool:
                    asset = pending[outcome.index]
                    code = None
                    if outcome.error is not None:
                        code = (
                            outcome.error.code
                            if isinstance(outcome.error, WorkerResourceError)
                            else "normalization_worker_timeout"
                            if isinstance(outcome.error, TimeoutError)
                            else "normalization_worker_failed"
                        )
                    elif outcome.value.failure_code is not None:
                        code = outcome.value.failure_code
                    else:
                        result = outcome.value
                        # Stage only authenticated bytes. Canonical asset metadata
                        # stays raw until its ordered map/persistence step starts,
                        # so a checkpoint or cancellation cannot publish a half-
                        # normalized asset or lose the raw coordinate mapping.
                        staged_asset = asset.model_copy(update={
                            "content": result.content,
                            "size": len(result.content),
                            "normalized_hash": result.normalized_hash,
                        })
                        reference = SourceReference.from_asset(staged_asset)
                        try:
                            if self._artifact_store is None:
                                raise SourceUnavailable()
                            stored_hash, _ = await self._artifact_store.store_js(
                                result.content, asset.url,
                            )
                            if stored_hash != reference.source_hash:
                                raise SourceUnavailable()
                        except (AtomicCommitError, UnsafePathError, MemoryError):
                            raise
                        except Exception:
                            code = "normalization_persistence_failed"
                        else:
                            prepared[asset.id] = (reference, result.line_mapper)
                    if code is not None:
                        preparation_failed.add(asset.id)
                        self._retry_barriers.add(
                            PipelineStage.CRAWL.value if code == "asset_source_unavailable"
                            else PipelineStage.DOWNLOAD.value
                        )
                        self._add_completeness_issue(
                            code=code, stage=PipelineStage.NORMALIZE.value,
                            message="A JavaScript asset did not complete isolated normalization",
                            retryable=True, affected_count=1,
                        )
                    # A staged JS artifact alone is not a normalize-stage ACK.
                    return False

                await self._await_with_stage_heartbeat(
                    run_isolated_normalization(
                        pending, config=self.config,
                        artifact_path=self._artifact_store.base_path
                        if self._artifact_store else None,
                        source_references=self._asset_bodies.sources,
                        mode="remote", on_result=receive_normalized,
                    ),
                    stage=PipelineStage.NORMALIZE,
                    detail="isolated normalization",
                    heartbeat_event="normalize_heartbeat",
                    log_fields={"operation": "isolated_normalize"},
                )
                if (
                    self.config.parser.resolve_sourcemaps and self._artifact_store is not None
                    and supports_remote_sourcemap_worker(self._artifact_store, sourcemap_resolver)
                ):
                    map_assets = [
                        asset.model_copy(update={
                            "content": b"", "sourcemap_content": None,
                            "size": prepared[asset.id][0].size,
                            "normalized_hash": prepared[asset.id][0].normalized_hash,
                        })
                        for asset in pending if asset.id in prepared
                    ]

                    async def acquire_map(
                        operation: Awaitable[tuple[str, str] | None], asset: JSAsset, base: str,
                    ) -> tuple[str, str] | None:
                        return await self._await_with_stage_heartbeat(
                            operation, stage=PipelineStage.NORMALIZE,
                            detail="sourcemap check", heartbeat_event="normalize_heartbeat",
                            log_fields={"url": base[:160], "operation": "sourcemap_check"},
                        )

                    prepared_maps = {
                        asset.id: asyncio.get_running_loop().create_future() for asset in map_assets
                    }

                    def receive_map(asset_id: str, outcome: SlotOutcome) -> None:
                        prepared_maps[asset_id].set_result(outcome)

                    map_preparation_task = asyncio.create_task(self._await_with_stage_heartbeat(
                        prepare_remote_sourcemaps(
                            map_assets, config=self.config, store=self._artifact_store,
                            sources={key: value[0] for key, value in prepared.items()},
                            resolver=sourcemap_resolver, base_cap=_MAX_SOURCEMAP_PROVENANCE_BASES,
                            supplemental_limit=_MAX_SUPPLEMENTAL_SOURCE_BYTES, acquire=acquire_map,
                            on_result=receive_map, undeclared=undeclared_maps,
                            supplemental_limit_for=self._supplemental_source_limit,
                        ),
                        stage=PipelineStage.NORMALIZE, detail="isolated source-map preparation",
                        heartbeat_event="normalize_heartbeat",
                        log_fields={"operation": "isolated_sourcemap"},
                    ))

            for index, asset in enumerate(assets, 1):
                if asset.content_hash in processed:
                    self.progress.set_detail(
                        self._format_normalize_detail(index, total_assets, asset.url, "skipped")
                    )
                    self.progress.update(1)
                    continue
                if asset.id in preparation_failed:
                    unavailable_sources = True
                    completed_attempts += 1
                    self.progress.update(1)
                    continue
                prepared_map = None
                map_future = prepared_maps.get(asset.id)
                if map_future is not None:
                    assert map_preparation_task is not None
                    await asyncio.wait(
                        (map_future, map_preparation_task), return_when=asyncio.FIRST_COMPLETED,
                    )
                    if map_preparation_task.done():
                        await map_preparation_task
                    if not map_future.done():
                        raise WorkerFailure("sourcemap_result_missing")
                    prepared_map = map_future.result()
                    del prepared_maps[asset.id]
                    if prepared_map.error is None and prepared_map.value.status == "fallback":
                        # The fallback reuses this resolver's mutable diagnostic
                        # state; settle background acquisition before entering it.
                        await map_preparation_task
                try:
                    if isolated:
                        if self._artifact_store is None:
                            raise SourceUnavailable()
                        reference, mapper = prepared.pop(asset.id)
                        staged_asset = asset.model_copy(update={
                            "content": b"", "size": reference.size,
                            "normalized_hash": reference.normalized_hash,
                        })
                        normalized_content = await reference.load(self._artifact_store, staged_asset)
                        asset.content = normalized_content
                        asset.size = reference.size
                        asset.normalized_hash = reference.normalized_hash
                        self._asset_bodies.sources.pop(asset.id, None)
                        self._line_mappers[asset.content_hash] = mapper
                    elif self._artifact_store is not None:
                        await self._asset_bodies.materialize_source(asset, self._artifact_store)
                except SourceUnavailable:
                    unavailable_sources = True
                    self._retry_barriers.add(PipelineStage.CRAWL.value)
                    self._add_completeness_issue(
                        code="asset_source_unavailable", stage=PipelineStage.NORMALIZE.value,
                        message="A stored JavaScript source is unavailable", retryable=True,
                        affected_count=1,
                    )
                    completed_attempts += 1
                    self.progress.update(1)
                    continue
                retryable_normalization_failure = False
                map_preparation_applied = (
                    prepared_map is not None
                    and (prepared_map.error is not None or prepared_map.value.status != "fallback")
                )
                # Beautify
                original_hash = asset.content_hash or self.dedup.compute_hash(asset.content)
                content = (
                    ""
                    if map_preparation_applied
                    else decode_js_bytes(asset.content, encoding=asset_text_encoding(asset))
                )
                skip_reason = self._beautify_skip_reason(asset.content) if not isolated else ""
                if isolated:
                    result = None
                elif skip_reason:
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

                if result is not None and result.success:
                    # Store beautified content for use in parse/analyze stages
                    normalized_content = result.content.encode("utf-8")
                    asset.content = normalized_content
                    content = result.content
                    asset.size = len(normalized_content)
                    asset.content_hash = original_hash
                    asset.normalized_hash = self.dedup.compute_hash(
                        normalized_content
                    )

                if result is not None:
                    self._line_mappers[original_hash] = result.line_mapper

                # Resolve sourcemap
                if map_preparation_applied:
                    assert prepared_map is not None
                    applied_retryable_failure = apply_remote_sourcemap_preparation(
                        self, asset, prepared_map,
                        base_cap=_MAX_SOURCEMAP_PROVENANCE_BASES,
                        supplemental_limit=self._supplemental_source_limit(asset),
                    )
                    assert applied_retryable_failure is not None
                    retryable_normalization_failure = applied_retryable_failure
                if self.config.parser.resolve_sourcemaps and not map_preparation_applied:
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
                    if resolved_maps:
                        undeclared_maps.note_declared(asset)
                    elif not resolution_failures:
                        # No directive in the source: the response header may still declare the
                        # map; failing that, ask once for the conventional `<script>.map`.
                        undeclared_plan = undeclared_maps.plan(asset)
                        undeclared_map: SourceMapInfo | None = None
                        if undeclared_plan is not None and undeclared_plan[0] == "header":
                            if callable(resolve_map_reference):
                                undeclared_map = await self._await_with_stage_heartbeat(
                                    resolve_map_reference(undeclared_plan[1], asset.url),
                                    stage=PipelineStage.NORMALIZE,
                                    detail=sourcemap_detail,
                                    heartbeat_event="normalize_heartbeat",
                                    log_fields={
                                        "url": asset.url[:160],
                                        "operation": "sourcemap_header",
                                    },
                                )
                                if undeclared_map is not None:
                                    undeclared_maps.note_declared(asset)
                                elif sourcemap_resolver.last_diagnostic.status == "failed":
                                    resolution_failures.append(sourcemap_resolver.last_diagnostic)
                        elif undeclared_plan is not None and callable(probe_map):
                            undeclared_map = await self._await_with_stage_heartbeat(
                                probe_map(asset.url),
                                stage=PipelineStage.NORMALIZE,
                                detail=sourcemap_detail,
                                heartbeat_event="normalize_heartbeat",
                                log_fields={
                                    "url": asset.url[:160],
                                    "operation": "sourcemap_probe",
                                },
                            )
                            undeclared_maps.record_probe(asset, undeclared_map is not None)
                        if undeclared_map is not None:
                            resolved_maps.append(undeclared_map)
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
                        supplemental_limit = self._supplemental_source_limit(asset)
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
                                if supplemental_bytes + source_bytes > supplemental_limit:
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
                                    "byte_cap": supplemental_limit,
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
                        stage_state=normalize_stage_state(),
                    )
                    schedule.acknowledge()
                self.progress.update(1)
            if map_preparation_task is not None:
                await map_preparation_task

        finally:
            cleanup_failure = None
            if map_preparation_task is not None:
                if not map_preparation_task.done():
                    map_preparation_task.cancel()
                drain = asyncio.gather(map_preparation_task, return_exceptions=True)
                while not drain.done():
                    try:
                        await asyncio.shield(drain)
                    except asyncio.CancelledError:
                        pass
                failure = drain.result()[0]
                if isinstance(failure, WorkerCleanupError):
                    cleanup_failure = failure
            await sourcemap_resolver.teardown()
            if cleanup_failure is not None:
                raise cleanup_failure

        self._normalize_stage_state = normalize_stage_state()
        if checkpoint_enabled and (pending_attempts == 0 or unavailable_sources):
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
        awaitable: Awaitable[_T],
        *,
        stage: PipelineStage,
        detail: str,
        heartbeat_event: str,
        log_fields: dict[str, Any] | None = None,
    ) -> _T:
        """Await work while periodically refreshing progress detail for long-running operations."""
        task = asyncio.ensure_future(awaitable)
        heartbeat_seconds = max(self._normalize_heartbeat_seconds, 0.1)
        started = perf_counter()

        try:
            while True:
                try:
                    return await asyncio.wait_for(asyncio.shield(task), timeout=heartbeat_seconds)
                except asyncio.TimeoutError:
                    if task.done():
                        # The awaited operation may itself report a deadline.
                        # Do not turn that terminal failure into endless heartbeats.
                        return task.result()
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

    async def _stage_parse(
        self,
        assets: list[JSAsset],
        processed_hashes: set[str] | None = None,
    ) -> None:
        """Parse JS to AST."""
        if self.config.performance.execution == "isolated":
            await run_remote_parse_stage(self, assets, processed_hashes)
            return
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
        schedule = DurableCheckpointSchedule.for_performance(
            self.config.performance,
            observed_count=restored_count,
            durable_count=restored_count,
        )
        checkpoint_enabled = self._finding_store is not None
        pending_attempts = len(assets) - restored_count
        completed_attempts = 0

        parse_payloads: list[_ParseWorkerPayload] = [
            (
                index,
                asset.content,
                asset.language_hint,
                self.config,
                asset_text_encoding(asset),
            )
            for index, asset in enumerate(assets)
            if asset.content_hash not in restored_hashes
            and not (
                asset.content_hash in self._resume_missing_ast_hashes
                and not self._asset_parse_source_available(asset)
            )
        ]
        # Instance-level parser overrides are an explicit dependency injection hook used by
        # callers/tests. Production parsers keep ``parse`` on the class and always take the
        # killable process path below.
        if "parse" in vars(self.parser):
            parse_outcomes: list[_ParseWorkerResult | BaseException] = [
                (
                    index,
                    self.parser.parse(
                        decode_js_bytes(content, encoding=encoding),
                        language_hint=language_hint,
                    ),
                )
                for index, content, language_hint, _config, encoding in parse_payloads
            ]
        else:
            parse_outcomes = await _run_bounded_process_batches(
                _parse_asset_task,
                parse_payloads,
                workers=_parallel_workers(),
                timeout=self.config.parser.analysis_worker_timeout,
                initializer=_init_parse_worker,
                initargs=(self.config,),
                timeout_for=lambda payload: _asset_work_timeout(
                    self.config, payload[1], is_first_party=assets[payload[0]].is_first_party,
                ),
                startup_timeout=self.config.performance.worker_start_timeout_s,
            )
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

    def _asset_parse_source_available(self, asset: JSAsset) -> bool:
        """Require the exact normalized source view claimed by resumed asset metadata."""
        reference = self._asset_bodies.sources.get(asset.id)
        if reference is not None:
            return (
                asset.content == b""
                and (asset.id, asset.content_hash, asset.normalized_hash, asset.size)
                == (reference.asset_id, reference.content_hash, reference.normalized_hash,
                    reference.size)
            )
        expected_hash = asset.normalized_hash or asset.content_hash
        if not expected_hash:
            return True
        return hashlib.sha256(asset.content).hexdigest() == expected_hash

    def _frontier_asset_facts(self, asset: JSAsset) -> _FrontierAssetFacts | None:
        """Dependency evidence of one parsed asset, or ``None`` when it has no usable parse.

        Isolated execution already computed the evidence in its parse worker. The legacy path
        builds it here once per parse result: the fixed-point loop revisits every asset on each
        round, and neither the IR nor the runtime walk depends on what was discovered since.
        """
        if self.config.performance.execution == "isolated":
            summary = self._parse_summaries.get(asset.content_hash)
            if summary is None or not summary.success or not summary.has_ast:
                return None
            return _FrontierAssetFacts(
                imports=tuple(summary.imports),
                runtime=summary.runtime_facts or EMPTY_FACTS,
                error=summary.frontier_error,
            )
        parse_result = self._parse_results.get(asset.content_hash)
        if not parse_result or not parse_result.ast:
            return None
        cached = self._frontier_facts.get(asset.content_hash)
        if cached is not None and cached[0] is parse_result:
            return cached[1]
        imports: tuple[str, ...] = ()
        runtime = EMPTY_FACTS
        error: str | None = None
        try:
            ir = self.ir_builder.build(parse_result.ast, asset.url, asset.content_hash)
            imports = tuple(declaration.source for declaration in ir.imports)
        except Exception as exc:
            error = type(exc).__name__
        try:
            # The lexical fallback needs the source only for a structure-less (regex) AST.
            source = (
                decode_js_bytes(asset.content, encoding=asset_text_encoding(asset))
                if parse_result.ast.get("regex_fallback") and asset.content
                else None
            )
            runtime = analyze_parsed_bundle(parse_result.ast, source)
        except Exception as exc:
            if error is None:
                error = type(exc).__name__
        facts = _FrontierAssetFacts(imports=imports, runtime=runtime, error=error)
        self._frontier_facts[asset.content_hash] = (parse_result, facts)
        return facts

    def _frontier_discard_runtime_facts(self, content_hash: str, error: str) -> None:
        """Stop using runtime facts that could not be resolved; later rounds keep the imports."""
        summary = self._parse_summaries.get(content_hash)
        if summary is not None:
            summary.runtime_facts = EMPTY_FACTS
        cached = self._frontier_facts.get(content_hash)
        if cached is not None:
            parse_result, facts = cached
            self._frontier_facts[content_hash] = (
                parse_result,
                _FrontierAssetFacts(imports=facts.imports, runtime=EMPTY_FACTS, error=facts.error),
            )
        state = self._frontier_state
        for key in [key for key in state.resolutions if key[0] == content_hash]:
            del state.resolutions[key]
        # The pools are rebuilt from the evidence that remains, without the dropped ids.
        state.pools.clear()
        state.pooled_hashes.clear()
        state.merged_ids.clear()
        logger.warning("dependency_frontier_runtime_unresolvable", error=error)

    def _frontier_chunk_ids(
        self,
        evidence: Sequence[tuple[JSAsset, _FrontierAssetFacts]],
    ) -> dict[str, tuple[str, ...]]:
        """Chunk ids each asset may pass to a runtime that accepts ids it does not list itself.

        A webpack chunk asks for other chunks with ``X.e(<id>)``, and all files of one build
        share one chunk-loading global (``self.webpackChunk<name>``). Ids are therefore pooled
        per global and never across unrelated runtimes; a file without such a global keeps only
        its own calls. The pools live for the whole fixed point: an asset is pooled once, and an
        asset's ids are merged again only when a pool it reads from has grown.
        """
        state = self._frontier_state
        for asset, facts in evidence:
            if asset.content_hash in state.pooled_hashes:
                continue
            state.pooled_hashes.add(asset.content_hash)
            for name in facts.runtime.chunk_globals:
                bucket = state.pools.setdefault(name, {})
                for chunk_id in facts.runtime.ensure_chunk_ids:
                    if len(bucket) >= MAX_CHUNK_IDS:
                        break
                    bucket.setdefault(chunk_id, None)
        ids: dict[str, tuple[str, ...]] = {}
        for asset, facts in evidence:
            runtime = facts.runtime
            if not any(rule.accepts_unknown_ids for rule in runtime.chunk_rules):
                continue
            # Pools only grow (until a discard rebuilds them), so their sizes version them.
            sizes = tuple(len(state.pools.get(name, ())) for name in runtime.chunk_globals)
            cached = state.merged_ids.get(asset.content_hash)
            if cached is None or cached[0] is not runtime or cached[1] != sizes:
                merged: dict[str, None] = dict.fromkeys(runtime.ensure_chunk_ids)
                for name in runtime.chunk_globals:
                    for chunk_id in state.pools.get(name, ()):
                        if len(merged) >= MAX_CHUNK_IDS:
                            break
                        merged.setdefault(chunk_id, None)
                cached = (runtime, sizes, tuple(merged))
                state.merged_ids[asset.content_hash] = cached
            ids[asset.content_hash] = cached[2]
        return ids

    def _frontier_resolution_bases(
        self,
        asset: JSAsset,
        facts: _FrontierAssetFacts,
        chunk_ids: tuple[str, ...],
    ) -> list[str]:
        """The URLs one asset's references are resolved against: its own and every other URL
        it was served at, in URL order.

        They are bounded by resolution work, not by count: the first bases are kept while the
        asset's per-base work (``_frontier_base_work``) times their number stays within
        ``_FRONTIER_RESOLUTION_WORK_BUDGET`` - never fewer than
        ``_FRONTIER_MAX_RESOLUTION_BASES`` - and only a cut that drops a base with something to
        resolve is reported (once per run). Chunk ids pooled in later rounds add work, so a later
        round may keep fewer bases; a base it no longer keeps is not resolved again.
        """
        bases = sorted({asset.url, *(entry.url for entry in asset.provenance if entry.url)})
        cached = self._frontier_state.base_work.get(asset.content_hash)
        if (
            cached is not None
            and cached[0] is facts.runtime
            and cached[2] is chunk_ids
            and cached[1] == facts.imports
        ):
            work = cached[3]
        else:
            # The demand count walks the rules' ids; an unchanged asset is not counted again.
            work = self._frontier_base_work(facts, chunk_ids)
            self._frontier_state.base_work[asset.content_hash] = (
                facts.runtime, facts.imports, chunk_ids, work,
            )
        if work == 0:
            return bases
        kept = max(_FRONTIER_MAX_RESOLUTION_BASES, _FRONTIER_RESOLUTION_WORK_BUDGET // work)
        if len(bases) <= kept:
            return bases
        if asset.content_hash not in self._frontier_base_capped_hashes:
            self._frontier_base_capped_hashes.add(asset.content_hash)
            self._add_completeness_issue(
                code="dependency_frontier_truncated",
                stage=PipelineStage.PARSE.value,
                message=(
                    "An asset was served at more URLs than its script references are "
                    "resolved against"
                ),
                affected_count=len(bases) - kept,
                details={"limit": kept, "truncated": True},
            )
        return bases[:kept]

    @staticmethod
    def _frontier_base_work(facts: _FrontierAssetFacts, chunk_ids: tuple[str, ...]) -> int:
        """What resolving one asset against one base costs: one unit per import specifier,
        runtime reference and chunk-filename evaluation (the latter bounded per base)."""
        work = len(facts.imports)
        runtime = facts.runtime
        if not runtime.is_empty:
            work += len(runtime.references) + min(
                MAX_CHUNK_FILENAMES, chunk_filename_demand(runtime, chunk_ids),
            )
        return work

    def _frontier_import_targets(
        self,
        asset: JSAsset,
        facts: _FrontierAssetFacts,
        base_url: str,
    ) -> _FrontierImports:
        """In-scope targets of the asset's static/dynamic imports against one base, memoized.

        A specifier that is not a URL a browser could request (an unparseable authority such as
        ``http://[::1``) names no script and is skipped instead of aborting the scan.
        """
        key = (asset.content_hash, base_url)
        entry = self._frontier_state.imports.get(key)
        if entry is not None and entry.sources == facts.imports:
            return entry
        targets: dict[str, None] = {}
        for import_source in facts.imports:
            source = import_source.strip()
            if not source or source.startswith(("data:", "blob:", "node:")):
                continue
            if not source.startswith((".", "/", "http://", "https://")):
                continue
            try:
                resolved = urljoin(base_url, source)
            except ValueError:
                continue
            if self.scope.is_allowed(resolved):
                targets.setdefault(resolved, None)
        entry = _FrontierImports(sources=facts.imports, targets=tuple(targets))
        self._frontier_state.imports[key] = entry
        return entry

    def _frontier_resolution(
        self,
        asset: JSAsset,
        runtime: BundleRuntimeFacts,
        base_url: str,
        documents: tuple[str, ...],
        chunk_ids: tuple[str, ...],
    ) -> _FrontierResolution:
        """The memoized resolution of ``runtime`` against ``base_url``, brought up to date.

        A new base, another runtime or other documents resolve the runtime completely; chunk ids
        pooled since then are resolved on their own. Either way at most ``MAX_CHUNK_FILENAMES``
        chunk filenames are evaluated for the asset; a cut is reported once per run.
        """
        state = self._frontier_state
        key = (asset.content_hash, base_url)
        entry = state.resolutions.get(key)
        if entry is None or entry.runtime is not runtime or entry.documents != documents:
            fresh = _FrontierResolution(runtime=runtime, documents=documents)
            limit = MAX_CHUNK_FILENAMES
            demand = chunk_filename_demand(runtime, chunk_ids)
            self._frontier_place(fresh, resolve_runtime_urls(
                runtime,
                script_url=base_url,
                document_urls=documents,
                extra_chunk_ids=chunk_ids,
            ))
            # Kept only once the resolution succeeded; a failing one is retried or dropped.
            state.resolutions[key] = entry = fresh
            resolved_ids = chunk_ids
        elif chunk_ids is entry.chunk_ids:
            return entry
        else:
            resolved_ids = tuple(
                chunk_id for chunk_id in chunk_ids if chunk_id not in entry.resolved_ids
            )
            if not resolved_ids:
                entry.chunk_ids = chunk_ids
                return entry
            limit = max(0, MAX_CHUNK_FILENAMES - entry.spent)
            demand = chunk_filename_demand(runtime, resolved_ids, extra_ids_only=True)
            if demand and limit:
                self._frontier_place(entry, resolve_runtime_urls(
                    runtime,
                    script_url=base_url,
                    document_urls=documents,
                    extra_chunk_ids=resolved_ids,
                    chunk_filename_limit=limit,
                    extra_ids_only=True,
                ))
                entry.dirty = True
        entry.chunk_ids = chunk_ids
        entry.resolved_ids.update(resolved_ids)
        entry.spent += min(demand, limit)
        if demand > limit and asset.content_hash not in self._frontier_truncated_hashes:
            self._frontier_truncated_hashes.add(asset.content_hash)
            self._add_completeness_issue(
                code="dependency_frontier_truncated",
                stage=PipelineStage.PARSE.value,
                message=(
                    "A bundle runtime named more script references than static "
                    "evaluation retains"
                ),
                affected_count=1,
                details={"limit": MAX_CHUNK_FILENAMES, "truncated": True},
            )
        return entry

    def _frontier_place(
        self,
        entry: _FrontierResolution,
        results: Iterable[ResolvedRuntimeUrl],
    ) -> None:
        """Gate resolved URLs once (normalisation, scope) and file them in ``entry``.

        A URL belongs where its first occurrence in a complete resolution puts it: a result
        with a lower ``order`` than the one already filed moves the URL.
        """
        for item in results:
            resolved = normalize_url(item.url)
            if not resolved or not self.scope.is_allowed(resolved):
                continue
            place = item.group if item.inferred else ""
            previous = entry.placed.get(resolved)
            if previous is not None:
                if previous[0] <= item.order:
                    continue
                self._frontier_unplace(entry, resolved, previous[1])
            entry.placed[resolved] = (item.order, place)
            identity = self.dedup.resource_url_identity(resolved)
            if item.inferred:
                group = entry.groups.setdefault(place, _FrontierGroup())
                group.members[resolved] = (identity, item.kind, item.order)
                group.identities.add(identity)
            else:
                entry.stated[resolved] = (identity, item.kind)

    @staticmethod
    def _frontier_unplace(entry: _FrontierResolution, url: str, place: str) -> None:
        if not place:
            entry.stated.pop(url, None)
            return
        group = entry.groups.get(place)
        if group is not None and group.members.pop(url, None) is not None:
            group.identities = {member[0] for member in group.members.values()}

    def _frontier_single_identity_assets(
        self,
        assets: Sequence[JSAsset],
    ) -> dict[str, list[JSAsset]]:
        """Collected assets by identity, for every asset that was served at one identity only.

        One body served for several URLs - the fallback page a host answers every unknown path
        with - is not evidence that any of those URLs exists, so such an asset confirms nothing.
        """
        singles: dict[str, list[JSAsset]] = {}
        for asset in assets:
            identities = {
                self.dedup.resource_url_identity(url)
                for url in (asset.url, *(entry.url for entry in asset.provenance))
                if url
            }
            if len(identities) == 1:
                singles.setdefault(identities.pop(), []).append(asset)
        return singles

    @staticmethod
    def _frontier_is_script_body(body: bytes) -> bool:
        """A non-empty body that does not start like an HTML document."""
        head = body[:_FRONTIER_SNIFF_BYTES].lstrip(_FRONTIER_LEADING_NOISE)
        return bool(head) and _FRONTIER_HTML_DOCUMENT.match(head) is None

    async def _frontier_body_confirms(self, asset: JSAsset) -> bool:
        """Whether a collected response is a script that may confirm an inferred base.

        Isolated execution keeps bodies in the artifact store; such a body is read once per
        content hash, and a body that is no longer available confirms nothing.
        """
        verdicts = self._frontier_state.script_bodies
        verdict = verdicts.get(asset.content_hash)
        if verdict is None:
            body = asset.content
            reference = self._asset_bodies.sources.get(asset.id)
            if not body and reference is not None and self._artifact_store is not None:
                try:
                    body = await reference.load(self._artifact_store, asset)
                except SourceUnavailable:
                    body = b""
            verdict = self._frontier_is_script_body(body)
            verdicts[asset.content_hash] = verdict
        return verdict

    async def _frontier_group_confirmed(
        self,
        group: _FrontierGroup,
        singles: Mapping[str, list[JSAsset]],
    ) -> bool:
        """Whether a member of the group was collected as a script of its own."""
        for identity in sorted(group.identities.intersection(singles)):
            for asset in singles[identity]:
                if await self._frontier_body_confirms(asset):
                    return True
        return False

    async def _frontier_runtime_offers(
        self,
        entry: _FrontierResolution,
        *,
        known_urls: set[str],
        known_identities: set[str],
        singles: Mapping[str, list[JSAsset]],
    ) -> list[tuple[str, str]]:
        """``(url, kind)`` of the entry's candidates that are not references yet.

        A stated URL is offered until it is known. Of a group whose inferred base is not
        confirmed, only the first ``_FRONTIER_INFERRED_BASE_PROBES`` members (in the order of a
        complete resolution) are ever offered; once a member was collected as a script of its
        own, every member is.
        """
        offers: list[tuple[str, str]] = []
        for url in list(entry.stated):
            identity, kind = entry.stated[url]
            if url in known_urls or identity in known_identities:
                del entry.stated[url]
            else:
                offers.append((url, kind))
        for name in sorted(entry.groups):
            group = entry.groups[name]
            if not group.confirmed:
                group.confirmed = await self._frontier_group_confirmed(group, singles)
            pending = sorted(
                (order, url, kind)
                for url, (identity, kind, order) in group.members.items()
                if url not in known_urls and identity not in known_identities
            )
            if not group.confirmed:
                attempted = len(group.members) - len(pending)
                pending = pending[: max(0, _FRONTIER_INFERRED_BASE_PROBES - attempted)]
            elif not pending:
                # Confirmed and fully requested: only `placed` is still needed.
                group.members.clear()
                group.identities.clear()
            offers.extend((url, kind) for _order, url, kind in pending)
        return offers

    @staticmethod
    def _frontier_needs_offers(entry: _FrontierResolution, new_singles: set[str]) -> bool:
        """Whether an entry can name a new candidate this round.

        Known URLs only accumulate, so an entry that offered nothing last round offers nothing
        again unless its inputs changed (it is then dirty) or a newly collected response may
        confirm one of its inferred groups.
        """
        return entry.dirty or any(
            not group.confirmed and not group.identities.isdisjoint(new_singles)
            for group in entry.groups.values()
        )

    async def _expand_dependency_frontier(
        self,
        js_refs: list[JSReference],
        assets: list[JSAsset],
    ) -> tuple[list[JSReference], list[JSAsset]]:
        """Follow statically known script references to a fixed point or the global cap.

        Besides ES/dynamic imports this follows what a bundler runtime names without an
        ``import``: webpack chunk maps, ``new Worker`` / ``SharedWorker`` targets, service-worker
        registrations, ``importScripts``, Vite preload tables and Next.js build manifests. Every
        candidate still passes scope here and the request-URL, rate-limit and size policy in the
        download stage; nothing is fetched outside those gates.
        """
        try:
            return await self._expand_dependency_frontier_rounds(js_refs, assets)
        finally:
            # The evidence cache pins every legacy parse result, and with it the AST, that the
            # analyze stage releases when it is done. It and the resolution memo are needed only
            # while the fixed point is being computed.
            self._frontier_facts.clear()
            self._frontier_state = _FrontierState()

    async def _expand_dependency_frontier_rounds(
        self,
        js_refs: list[JSReference],
        assets: list[JSAsset],
    ) -> tuple[list[JSReference], list[JSAsset]]:
        """Fixed-point rounds of the dependency frontier, bounded in memory and work.

        Each asset's references are resolved once per base and kept (`_FrontierState`); later
        rounds only filter that memo against what is known, skip assets whose inputs did not
        change, and resolve newly pooled chunk ids on their own. A round keeps only the
        ``remaining`` smallest new URLs (the cap's URL-order contract) and counts the rest, and
        it yields to the event loop after every asset.
        """
        state = self._frontier_state
        known_urls = {ref.url for ref in js_refs}
        known_identities = {self.dedup.resource_url_identity(url) for url in known_urls}
        max_files = self.config.crawler.max_js_files
        iterations = 0

        while True:
            evidence: list[tuple[JSAsset, _FrontierAssetFacts]] = []
            for asset in sorted(assets, key=lambda item: (item.url, item.content_hash)):
                facts = self._frontier_asset_facts(asset)
                if facts is None:
                    continue
                if facts.error is not None:
                    self._add_completeness_issue(
                        code="dependency_frontier_ir_failed",
                        stage=PipelineStage.PARSE.value,
                        message="An asset could not contribute imports to the dependency frontier",
                        affected_count=1,
                        details={"error": facts.error},
                    )
                if (
                    facts.runtime.truncated
                    and asset.content_hash not in self._frontier_truncated_hashes
                ):
                    self._frontier_truncated_hashes.add(asset.content_hash)
                    self._add_completeness_issue(
                        code="dependency_frontier_truncated",
                        stage=PipelineStage.PARSE.value,
                        message=(
                            "A bundle runtime named more script references than static "
                            "evaluation retains"
                        ),
                        affected_count=1,
                        details={
                            "limit": (
                                MAX_CHUNK_IDS
                                if "chunk_ids" in facts.runtime.truncated
                                else MAX_REFERENCES
                            ),
                            "truncated": True,
                        },
                    )
                evidence.append((asset, facts))
            chunk_ids = self._frontier_chunk_ids(evidence)
            singles = self._frontier_single_identity_assets(assets)
            new_singles = set(singles).difference(state.single_identities)
            state.single_identities.update(new_singles)
            selection = _FrontierSelection(
                _FRONTIER_ROUND_URLS
                if max_files is None
                else max_files - len(known_urls),
                preferred=self.first_party_unbounded if self._limits.enabled else None,
            )
            unresolvable: dict[str, str] = {}
            for asset, facts in evidence:
                load_context = asset.load_context
                document_base = _asset_document_base(asset)
                bases = self._frontier_resolution_bases(
                    asset, facts, chunk_ids.get(asset.content_hash, ()),
                )
                for base_url in bases:
                    imports = self._frontier_import_targets(asset, facts, base_url)
                    if not imports.dirty:
                        continue
                    offered = False
                    for target in imports.targets:
                        if target not in known_urls:
                            selection.offer(
                                target, base_url, load_context or base_url, LoadMethod.DYNAMIC_IMPORT,
                                document_base,
                            )
                            offered = True
                    imports.dirty = offered
                runtime = facts.runtime
                runtime_offers: list[tuple[str, str, str]] = []
                if not runtime.is_empty:
                    documents = tuple(sorted({
                        context
                        for context in (
                            load_context,
                            *(entry.load_context for entry in asset.provenance),
                        )
                        if context
                    }))
                    try:
                        for base_url in bases:
                            resolution = self._frontier_resolution(
                                asset,
                                runtime,
                                base_url,
                                documents,
                                chunk_ids.get(asset.content_hash, ()),
                            )
                            if not self._frontier_needs_offers(resolution, new_singles):
                                continue
                            offers = await self._frontier_runtime_offers(
                                resolution,
                                known_urls=known_urls,
                                known_identities=known_identities,
                                singles=singles,
                            )
                            resolution.dirty = bool(offers)
                            runtime_offers.extend((url, base_url, kind) for url, kind in offers)
                    except (AtomicCommitError, UnsafePathError, MemoryError):
                        raise
                    except Exception as exc:
                        # Runtime references are an addition to import resolution: one that
                        # cannot be resolved is reported and must never cost the scan.
                        unresolvable[asset.content_hash] = type(exc).__name__
                        runtime_offers = []
                for url, base_url, kind in runtime_offers:
                    method = _FRONTIER_KIND_LOAD_METHODS.get(kind, LoadMethod.DYNAMIC_IMPORT)
                    selection.offer(
                        url,
                        base_url,
                        load_context or base_url,
                        method,
                        "" if method is LoadMethod.WORKER else document_base,
                    )
                # One asset's resolution may be large; heartbeats and cancellation run between.
                await asyncio.sleep(0)
            for content_hash, error in sorted(unresolvable.items()):
                self._frontier_discard_runtime_facts(content_hash, error)
                self._add_completeness_issue(
                    code="dependency_frontier_ir_failed",
                    stage=PipelineStage.PARSE.value,
                    message="An asset could not contribute imports to the dependency frontier",
                    affected_count=1,
                    details={"error": error},
                )

            discovered = len(selection.discovered)
            if not discovered:
                break
            # Only the configured cap truncates. With the cap lifted the round size is just a
            # memory bound: whatever this round leaves out is still new next round, so the
            # expansion converges and nothing is dropped -- claiming truncation would be false.
            if max_files is not None and discovered > selection.limit:
                self._add_completeness_issue(
                    code="dependency_frontier_truncated",
                    stage=PipelineStage.DOWNLOAD.value,
                    message="The global JavaScript cap truncated parsed dependency expansion",
                    affected_count=discovered - selection.limit,
                    details={"limit": max_files, "discovered": len(known_urls) + discovered},
                )
            ordered = selection.references()
            if not ordered:
                break

            js_refs.extend(ordered)
            known_urls.update(ref.url for ref in ordered)
            known_identities.update(self.dedup.resource_url_identity(ref.url) for ref in ordered)
            previous_hashes = {asset.content_hash for asset in assets}
            completed_download_refs = self._download_completion_tokens_from_state(
                self._download_stage_state
            )
            remote_terminal("collection", "started")
            # The round's stages checkpoint while they run; an interruption anywhere in the round
            # must resume the same job, so those checkpoints keep its scope (_store_checkpoint_unlocked).
            self._frontier_round_open = True
            try:
                assets = await self._stage_download(
                    js_refs,
                    assets,
                    completed_download_refs,
                )
                new_assets = [asset for asset in assets if asset.content_hash not in previous_hashes]
                if new_assets:
                    await self._stage_normalize(new_assets)
                    await self._stage_parse(new_assets)
            finally:
                self._frontier_round_open = False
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
            if iterations > (_FRONTIER_MAX_ROUNDS if max_files is None else max_files):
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
            # Store parse result for reuse in analyze stage
            self._parse_results[asset.content_hash] = result
            ast_persistence = await self._persist_ast(
                asset.content_hash,
                result.ast,
            )
            if ast_persistence is False:
                asset.ast_hash = None
                return False
            asset.ast_hash = ast_persistence if isinstance(ast_persistence, str) else (
                self.dedup.compute_hash(
                    json.dumps(result.ast, separators=(",", ":"), sort_keys=True).encode()
                )[:16]
            )
            metadata_persistence = await self._persist_asset_metadata(asset)
            if metadata_persistence is False:
                asset.ast_hash = None
                return False
            if asset.content_hash in self._resume_missing_ast_hashes:
                self._resume_rebuilt_ast_hashes.add(asset.content_hash)
            return True

        # A failed parse must never be checkpointed as completed. Resume from the normalized
        # source and retry it rather than reusing a false-complete empty analysis.
        self._retry_barriers.add(PipelineStage.NORMALIZE.value)
        asset.ast_hash = None
        return False

    async def _virtual_sources_of(
        self, asset: JSAsset, sourcemap: object, *, keep_content: bool,
    ) -> list[tuple[str, str | None, tuple[str, str], int]]:
        """The original sources the script's item would analyze (`admitted_virtual_sources`); a map
        held as an artifact is loaded here once to plan them. Without ``keep_content`` each item's
        worker loads that artifact itself; the text of a map held in memory is always kept."""
        from bundleInspector.core.virtual_source_work import admitted_sources

        if isinstance(sourcemap, SourceMapInfo):
            keep_content = True
        else:
            if type(sourcemap) is not SourceMapSnapshotReference or self._artifact_store is None:
                return []
            try:
                sourcemap = await sourcemap.load(self._artifact_store, asset)
            except (AtomicCommitError, UnsafePathError):
                raise
            except Exception:
                # The script's own item discloses its unavailable map.
                return []
        admitted = await settled_io(
            admitted_sources, sourcemap,
            unbounded=analysis_unbounded(self.config.crawler, asset.is_first_party),
        )
        return [
            (path, content if keep_content else None, key, size)
            for path, content, key, size in admitted
        ]

    async def _virtual_source_phase(
        self,
        payloads: list[tuple],
        assets: list[JSAsset],
        findings: list[Finding] | JournalFindings,
        processed: set[str],
        finding_groups: Any,
        workers: int,
    ) -> tuple[dict[int, Any], dict[str, list[dict[str, Any]]]]:
        """R4-04 (`core.virtual_source_work`): analyze the admitted original sources of each
        script's map as their own work items, before the scripts.

        Returns the `VirtualSourceOutcomes` each script's item merges, by payload position, and
        the durable outcome state by script content hash. A completed or failed outcome is a
        journal page and checkpoint state once received (on the checkpoint schedule), so a resumed
        run reuses it instead of analyzing that source again.
        """
        from bundleInspector.core.virtual_source_work import (
            VIRTUAL_SOURCE_STATE_KEY,
            VirtualSourceBudget,
            VirtualSourceItem,
            VirtualSourceOutcomes,
            outcome_entries,
            outcome_of,
            outcome_state,
            plan_items,
            restore_outcomes,
            store_outcome_findings,
        )

        isolated = self.config.performance.execution == "isolated"
        journal = findings.journal if type(findings) is JournalFindings else None
        pending_hashes = {payload[1].content_hash for payload in payloads}
        previous = (
            self._checkpoint_snapshot.stage_state.get(VIRTUAL_SOURCE_STATE_KEY)
            if self._checkpoint_snapshot is not None else None
        )
        known, state = await settled_io(restore_outcomes, previous, journal, pending_hashes)
        budget = VirtualSourceBudget()
        items: list[VirtualSourceItem] = []
        plans: dict[int, tuple[dict[tuple[str, str], Any], int]] = {}
        for position, payload in enumerate(payloads):
            if len(payload) != 5:
                continue
            admitted = await self._virtual_sources_of(payload[1], payload[3], keep_content=not isolated)
            if not admitted:
                continue
            planned, reused, inline_bytes = plan_items(
                position, admitted, known.get(payload[1].content_hash, {}), budget,
            )
            items.extend(planned)
            plans[position] = (reused, inline_bytes)
        received: dict[int, Any] = {}
        durable = journal is not None and self._finding_store is not None
        schedule = DurableCheckpointSchedule.for_performance(
            self.config.performance, observed_count=0, durable_count=0,
        )

        async def keep(position: int, result: object) -> bool:
            outcome = outcome_of(result)
            received[position] = outcome
            if not durable or outcome.status == "deadline":
                return False
            assert journal is not None
            item = items[position]
            blocks = await store_outcome_findings(journal, outcome)
            if blocks is None:
                return False
            state.setdefault(payloads[item.asset_index][1].content_hash, []).append(
                outcome_state(item.key, outcome, blocks),
            )
            if not schedule.observe():
                return False
            failures = self._checkpoint_persistence_failures
            await self._store_checkpoint(
                PipelineStage.PARSE, self._seed_urls, assets=assets,
                findings=finding_groups.flattened() if finding_groups is not None else findings,
                stage_state={
                    "analyze_complete_hashes": sorted(processed),
                    VIRTUAL_SOURCE_STATE_KEY: outcome_entries(state, pending_hashes),
                    **(finding_groups.checkpoint_state() if finding_groups is not None else {}),
                },
            )
            schedule.acknowledge()
            return self._checkpoint_persistence_failures == failures

        if items and not isolated:
            offset = 0

            async def batch_done(_batch: list[Any], results: list[Any]) -> None:
                nonlocal offset
                for result in results:
                    await keep(offset, result)
                    offset += 1

            results = await _run_bounded_process_batches(
                analyze_virtual_source_task,
                [(item, payloads[item.asset_index][1].is_first_party, self.config) for item in items],
                workers=workers,
                timeout=self.config.parser.analysis_worker_timeout,
                initializer=init_worker,
                initargs=(self.config,),
                timeout_for=lambda payload: _asset_work_timeout(
                    self.config, None, virtual_bytes=payload[0].size, is_first_party=payload[1],
                ),
                startup_timeout=self.config.performance.worker_start_timeout_s,
                on_batch=batch_done,
            )
            # Each batch was kept as it ended; keep any result a runner returned without one.
            for position, result in enumerate(results):
                if position not in received:
                    await keep(position, result)
        elif items:
            async def receive_source(outcome: SlotOutcome) -> bool:
                if (
                    type(outcome.index) is not int or not 0 <= outcome.index < len(items)
                    or outcome.index in received
                ):
                    raise WorkerFailure("virtual_source_result_identity_invalid")
                value = outcome.error if outcome.error is not None else outcome.value
                if type(value) is RemoteInputFailure and value.fatal:
                    raise WorkerFailure("remote_analysis_storage_integrity_failed")
                return await keep(outcome.index, value)

            await run_configured_asset_slots(
                analyze_remote_virtual_source,
                (RemoteVirtualSourceRequest(
                    position,
                    item,
                    payloads[item.asset_index][1].model_copy(update={"content": b"", "sourcemap_content": None}),
                    payloads[item.asset_index][3]
                    if type(payloads[item.asset_index][3]) is SourceMapSnapshotReference else None,
                    payloads[item.asset_index][1].is_first_party,
                ) for position, item in enumerate(items)),
                config=self.config, initializer=initialize_remote_analysis_worker,
                initargs=(self.config, self._artifact_store.base_path if self._artifact_store else None),
                on_result=receive_source,
                retain_values=False,
                referenced_input_bytes=lambda request: request.referenced_bytes,
                input_dimensions=lambda _request: AdmissionDimensions(virtual_sources=1),
                work_bytes=lambda request: request.item.size,
                unbounded=lambda request: analysis_unbounded(
                    self.config.crawler, request.is_first_party,
                ),
                text_fallback=True,
            )
        if len(received) != len(items):
            raise WorkerFailure("virtual_source_result_missing")
        outcomes: dict[int, Any] = {}
        for position, (reused, inline_bytes) in plans.items():
            merged = dict(reused)
            for item_position, item in enumerate(items):
                if item.asset_index == position:
                    merged[item.key] = received[item_position]
            outcomes[position] = VirtualSourceOutcomes(merged, inline_bytes)
        return outcomes, state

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

    async def _stage_analyze(
        self,
        assets: list[JSAsset],
        existing_findings: Sequence[Finding] | None = None,
        processed_hashes: set[str] | None = None,
    ) -> list[Finding] | JournalFindings:
        """Run detection rules."""
        # Dependency expansion has reached its fixed point. Isolated analysis
        # reparses inside its worker and does not need these import summaries.
        # Retain only scalar, source-bound dimensions for its admission estimate.
        admission_dimensions = snapshot_parse_dimensions(self._parse_summaries)
        self._parse_summaries.clear()
        self.progress.start_stage(PipelineStage.ANALYZE, len(assets))
        self._semantic_sarg_materializations.clear()
        self._semantic_sarg_conflicts.clear()

        # Register default rules
        self.rule_engine.register_defaults()

        workers = (
            configured_worker_count(self.config)
            if self.config.performance.execution == "isolated"
            else _parallel_workers()
        )
        injected_serial_collaborator = self.config.performance.execution != "isolated" and workers == 1 and any(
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
        findings: list[Finding] | JournalFindings
        if (
            not injected_serial_collaborator
            and supports_analysis_finding_journal(self._finding_store)
        ):
            journal = await self._finding_store.create_analysis_finding_journal(self.job_id)
            findings = JournalFindings(
                journal, existing_findings.blocks if type(existing_findings) is JournalFindings else (),
            )
            # The analysis findings (these and every later one) keep room in the journal for the
            # copies the later stages write (`AnalysisFindingAdmission`).
            open_admission = getattr(self._finding_store, "open_analysis_finding_admission", None)
            if callable(open_admission):
                open_admission(later_copies=self._journal_later_copies(), base=findings)
            if existing_findings and type(existing_findings) is not JournalFindings:
                await settled_io(findings.extend, existing_findings)
        else:
            findings = list(existing_findings or [])
        processed = set(processed_hashes or [])
        finding_groups = None
        if self.config.performance.execution == "isolated" and type(findings) is JournalFindings:
            from bundleInspector.core.remote_finding_groups import (
                RemoteFindingGroups,
                analysis_input_bindings,
            )

            finding_groups = RemoteFindingGroups(
                assets, findings,
                self._checkpoint_snapshot if existing_findings is not None else None, processed,
                input_bindings=analysis_input_bindings(assets, self._line_mappers, self._sourcemaps),
            )
            findings = finding_groups.flattened()
        unavailable_resume_hashes = (
            self._resume_missing_ast_hashes - self._resume_rebuilt_ast_hashes
        )

        to_analyze = [
            asset
            for asset in assets
            if asset.content_hash not in processed
            and asset.content_hash not in unavailable_resume_hashes
        ]
        for asset in to_analyze:
            remote_asset(asset, "admitted")
        if len(to_analyze) >= 1 and not injected_serial_collaborator:
            # The production serial path uses the same process boundary as parallel mode. The
            # worker parses and analyzes its asset, keeping the large AST inside the killable
            # process. Results are consumed in asset order for deterministic output.
            skipped = len(assets) - len(to_analyze)
            if skipped:
                self.progress.update(skipped)
            payloads = []
            for idx, asset in enumerate(to_analyze):
                base_payload = (
                    idx,
                    asset,
                    self._line_mappers.get(asset.content_hash),
                    self._sourcemaps.get(asset.content_hash),
                    self.config,
                )
                payloads.append(base_payload)

            def recover_result(
                payload: tuple, res: _AssetAnalysisResult | BaseException | RemoteInputFailure,
            ) -> _AssetAnalysisResult:
                if type(res) is RemoteInputFailure:
                    if res.index != payload[0] or res.fatal:
                        raise WorkerFailure("remote_analysis_storage_integrity_failed")
                    self._add_completeness_issue(
                        code=res.code, stage=PipelineStage.ANALYZE.value,
                        message="A stored analysis input is unavailable", retryable=True,
                        affected_count=1,
                    )
                    res = WorkerFailure(res.code)
                if isinstance(res, BaseException):
                    remote_asset(payload[1], "failed")
                    url = payload[1].url[:120]
                    timed_out = isinstance(res, TimeoutError)
                    logger.warning(
                        "analysis_worker_failed",
                        url=url,
                        timeout=timed_out,
                        exception_type=type(res).__name__,
                    )
                    if timed_out:
                        self._add_completeness_issue(
                            code=(
                                "parallel_worker_timeout"
                                if workers > 1
                                else "asset_analysis_timeout"
                            ),
                            stage=PipelineStage.ANALYZE.value,
                            message="Asset analysis exceeded its configured worker timeout",
                            retryable=True,
                            affected_count=1,
                            details={
                                "timeout_seconds": self.config.parser.analysis_worker_timeout,
                            },
                        )
                    if isinstance(res, WorkerResourceError):
                        self._add_completeness_issue(
                            code=res.code,
                            stage=PipelineStage.ANALYZE.value,
                            message="Asset analysis exceeded a resource limit or failed bounded transport",
                            retryable=True,
                            affected_count=1,
                        )
                    res = (
                        payload[0],
                        False,
                        [
                            (
                                "analysis timed out"
                                if timed_out
                                else f"analysis worker failed: {type(res).__name__}"
                            )
                        ],
                        None,
                        None,
                        [],
                        [],
                        {},
                        (),
                    )
                return cast(_AssetAnalysisResult, res)

            # Scripts whose analysis result arrived (R4-04: their sources' outcomes are merged).
            analyzed_positions: set[int] = set()

            async def apply_result(result: _AssetAnalysisResult) -> None:
                nonlocal findings
                (
                    idx,
                    parse_success,
                    parse_errors,
                    ast_hash,
                    parser_used,
                    worker_findings,
                    incomplete_events,
                    canary_telemetry,
                    semantic_sarg_materializations,
                ) = result
                asset = to_analyze[idx]
                asset.parse_success = parse_success
                asset.parser_used = parser_used
                asset.parse_errors = parse_errors
                if parse_success:
                    analyzed_positions.add(idx)
                remote_asset(
                    asset, "partial" if not parse_success or parse_errors else "completed",
                    incomplete_events=(incomplete_events,),
                )
                if not parse_success or parse_errors:
                    self._add_completeness_issue(
                        code="asset_analysis_incomplete",
                        stage=PipelineStage.ANALYZE.value,
                        message="A JavaScript asset was not fully analyzed",
                        affected_count=1,
                        # Every parse error is a contribution here (remote has no
                        # separate degraded-parse issue); a failed parse is loss.
                        details=(
                            asset_aggregate_issue_details(parse_errors, incomplete_events)
                            if parse_success else {}
                        ),
                    )
                if not parse_success:
                    self._retry_barriers.add(
                        PipelineStage.NORMALIZE.value
                    )
                    self._add_completeness_issue(
                        code="asset_analysis_failed",
                        stage=PipelineStage.ANALYZE.value,
                        message="A JavaScript asset failed during isolated analysis",
                        retryable=True,
                        affected_count=1,
                    )
                if ast_hash:
                    asset.ast_hash = ast_hash
                self._cross_module_summaries.add(
                    getattr(worker_findings, "cross_module_summary", None)
                )
                self._module_export_summaries.add(
                    getattr(worker_findings, "module_export_summary", None)
                )
                self._response_observer.observe_script(
                    asset, getattr(worker_findings, "technology_summary", None)
                )
                if finding_groups is not None:
                    await settled_io(finding_groups.store, asset, worker_findings)
                elif type(findings) is JournalFindings:
                    await settled_io(findings.extend, worker_findings)
                else:
                    findings.extend(worker_findings)
                self._promote_analysis_events(incomplete_events)
                if canary_telemetry:
                    logger.info(
                        "secret_suppression_canary_evaluated",
                        **canary_telemetry,
                    )
                for materialization in semantic_sarg_materializations:
                    self._retain_semantic_sarg(materialization)
                if parse_success:
                    if (
                        self.config.performance.execution != "isolated"
                        or await self._persist_asset_metadata(asset) is not False
                    ):
                        processed.add(asset.content_hash)
                self.progress.update(1)

            from bundleInspector.core.virtual_source_work import (
                VIRTUAL_SOURCE_STATE_KEY,
                outcome_entries,
            )

            # R4-04: each admitted original source is its own work item, before the scripts.
            source_outcomes, source_state = await self._virtual_source_phase(
                payloads, assets, findings, processed, finding_groups, workers,
            )

            def source_checkpoint_state() -> dict[str, Any]:
                # Only scripts whose own result has not arrived need their sources' outcomes.
                return {
                    VIRTUAL_SOURCE_STATE_KEY: outcome_entries(source_state, (
                        payload[1].content_hash for position, payload in enumerate(payloads)
                        if position not in analyzed_positions and payload[1].content_hash not in processed
                    )),
                }

            if self.config.performance.execution == "isolated":
                restored_count = sum(asset.content_hash in processed for asset in assets)
                schedule = DurableCheckpointSchedule.for_performance(
                    self.config.performance,
                    observed_count=restored_count,
                    durable_count=restored_count,
                )
                checkpoint_enabled = self._finding_store is not None
                next_index = 0
                acknowledged_prefix = 0
                received_indices: set[int] = set()

                async def receive(outcome: SlotOutcome) -> bool:
                    nonlocal next_index, acknowledged_prefix, findings
                    if (
                        type(outcome.index) is not int
                        or not 0 <= outcome.index < len(payloads)
                        or outcome.index in received_indices
                        or (finding_groups is None and outcome.index != next_index)
                    ):
                        raise WorkerFailure("remote_analysis_result_identity_invalid")
                    # Native journal pages commit in completion order. Only
                    # bounded descriptors are reordered for checkpoints/reports.
                    result = recover_result(
                        payloads[outcome.index],
                        outcome.error if outcome.error is not None else outcome.value,
                    )
                    if (
                        type(result) is not tuple or len(result) != 9
                        or type(result[0]) is not int or result[0] != outcome.index
                    ):
                        raise WorkerFailure("remote_analysis_result_identity_invalid")
                    await apply_result(result)
                    received_indices.add(outcome.index)
                    next_index += 1
                    terminal = next_index == len(payloads)
                    due = schedule.observe() if checkpoint_enabled else False
                    if checkpoint_enabled and (due or terminal):
                        if finding_groups is not None:
                            findings = finding_groups.flattened()
                        failures = self._checkpoint_persistence_failures
                        await self._store_checkpoint(
                            PipelineStage.ANALYZE if terminal else PipelineStage.PARSE,
                            self._seed_urls,
                            assets=assets,
                            findings=findings,
                            stage_state={
                                "analyze_complete_hashes": sorted(processed),
                                **source_checkpoint_state(),
                                **(finding_groups.checkpoint_state() if finding_groups is not None else {}),
                            },
                        )
                        schedule.acknowledge()
                        if self._checkpoint_persistence_failures != failures:
                            # Not stored (R4-01): the analysis continues, but no result is
                            # reported as committed to a durable snapshot.
                            return False
                        acknowledged_prefix = next_index
                        # This exact result is included in the just-committed
                        # snapshot even when an earlier input is still running.
                        return True
                    return finding_groups is None and outcome.index < acknowledged_prefix

                await run_configured_asset_slots(
                    analyze_remote_referenced_asset,
                    (RemoteAnalysisRequest(
                        (payload[0], payload[1].model_copy(update={"sourcemap_content": None}),
                         *payload[2:]),
                        self._asset_bodies.sources.get(payload[1].id),
                        source_outcomes.get(position),
                    ) for position, payload in enumerate(payloads)),
                    config=self.config, initializer=initialize_remote_analysis_worker,
                    initargs=(self.config, self._artifact_store.base_path
                              if self._artifact_store else None),
                    on_result=receive,
                    retain_values=False,
                    ordered_delivery=finding_groups is None,
                    referenced_input_bytes=lambda request: request.referenced_bytes,
                    input_dimensions=lambda request: remote_analysis_dimensions(
                        request, admission_dimensions, self.config,
                    ),
                    work_bytes=lambda request: (
                        request.source.size if request.source is not None
                        else len(request.payload[1].content)
                    ) + (
                        request.virtual_source_outcomes.inline_bytes
                        if request.virtual_source_outcomes is not None
                        else virtual_source_work_bytes(
                            request.payload[3],
                            unbounded=analysis_unbounded(
                                self.config.crawler, request.payload[1].is_first_party,
                            ),
                        )
                    ),
                    unbounded=lambda request: analysis_unbounded(
                        self.config.crawler, request.payload[1].is_first_party,
                    ),
                    text_fallback=True,
                )
                if next_index != len(payloads):
                    raise WorkerFailure("remote_analysis_result_missing")
                if finding_groups is not None:
                    findings = finding_groups.flattened()
            else:
                results = await _run_bounded_process_batches(
                    analyze_asset_task_with_telemetry,
                    [
                        (*payload, source_outcomes[position]) if position in source_outcomes else payload
                        for position, payload in enumerate(payloads)
                    ],
                    workers=workers,
                    timeout=self.config.parser.analysis_worker_timeout,
                    initializer=init_worker,
                    initargs=(self.config,),
                    timeout_for=lambda payload: _asset_work_timeout(
                        self.config, payload[1].content, payload[3],
                        payload[5].inline_bytes if len(payload) == 6 else None,
                        is_first_party=payload[1].is_first_party,
                    ),
                    startup_timeout=self.config.performance.worker_start_timeout_s,
                )
                # Preserve the legacy ordering: recover every worker failure first,
                # then apply all results in input order and publish one terminal state.
                recovered = [
                    recover_result(payload, res)
                    for payload, res in zip(payloads, results, strict=True)
                ]
                for result in sorted(recovered, key=lambda item: item[0]):
                    await apply_result(result)
                if self._finding_store is not None:
                    await self._store_checkpoint(
                        PipelineStage.ANALYZE,
                        self._seed_urls,
                        assets=assets,
                        findings=findings,
                        stage_state={
                            "analyze_complete_hashes": sorted(processed),
                            **source_checkpoint_state(),
                        },
                    )
            self._analyze_stage_state = {
                "analyze_complete_hashes": sorted(processed),
                **source_checkpoint_state(),
                **(finding_groups.checkpoint_state() if finding_groups is not None else {}),
            }
            self._parse_results.clear()
            self.progress.complete_stage()
            self._findings = findings
            logger.info("analyze_complete", findings=len(findings), parallel=workers)
            return findings

        asset_hashes = {
            asset.content_hash
            for asset in assets
            if asset.content_hash
        }
        processed.intersection_update(asset_hashes)
        restored_count = sum(
            1 for asset in assets if asset.content_hash in processed
        )
        schedule = DurableCheckpointSchedule.for_performance(
            self.config.performance,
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
            if checkpoint_enabled and (
                publication_due or is_terminal_attempt
            ):
                await self._store_checkpoint(
                    (
                        PipelineStage.ANALYZE
                        if is_terminal_attempt
                        else PipelineStage.PARSE
                    ),
                    self._seed_urls,
                    assets=assets,
                    findings=findings,
                    stage_state={
                        "analyze_complete_hashes": sorted(processed),
                        **(finding_groups.checkpoint_state() if finding_groups is not None else {}),
                    },
                )
                schedule.acknowledge()
            self.progress.update(1)

        for asset in assets:
            if asset.content_hash in processed:
                self.progress.update(1)
                continue
            if not asset.parse_success:
                remote_asset(asset, "partial")
                await checkpoint_completed_attempt()
                continue

            # Reuse parse result from _stage_parse instead of re-parsing
            parse_result = self._parse_results.get(asset.content_hash)
            if not parse_result or not parse_result.ast:
                remote_asset(asset, "failed")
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

            content = decode_js_bytes(asset.content, encoding=asset_text_encoding(asset))

            asset_findings: list[Finding] = []
            ir = None
            analysis_succeeded = True
            analysis_partial = False
            analysis_events = []
            enrichment_events: list[dict[str, Any]] = []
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
                context.metadata[SOURCE_ALIAS_URLS_METADATA_KEY] = source_alias_urls(
                    asset.url, (item.url for item in asset.provenance)
                )
                asset_findings = self.rule_engine.analyze(ir, context)
                if context.semantic_sarg_materialization is not None:
                    self._retain_semantic_sarg(context.semantic_sarg_materialization)
                analysis_events = context.metadata.get("analysis_incomplete", [])
                self._promote_analysis_events(analysis_events)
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
            # Request URLs resolve in the pages the asset ran in (F02-8), before the findings
            # are stored like every other analysis path.
            pages = self._analyzer.execution_pages(asset, asset.url)
            url_events: list[dict[str, Any]] = []
            self._analyzer._absolutize_request_urls(asset_findings, pages, asset.url, url_events)
            if url_events:
                enrichment_events.extend(url_events)
                self._promote_analysis_events(url_events)
                for event in url_events:
                    summary = _virtual_event_summary(event)
                    if summary and summary not in asset.parse_errors:
                        asset.parse_errors.append(summary)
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
                    enrichment_events.append(enrichment_event)
                    self._promote_analysis_events([enrichment_event])
                    summary = _virtual_event_summary(enrichment_event)
                    if summary and summary not in asset.parse_errors:
                        asset.parse_errors.append(summary)
                if analysis_succeeded:
                    mapped_sourcemap = self._sourcemaps.get(asset.content_hash)
                    self._cross_module_summaries.add(
                        self._analyzer._recorded_cross_module_summary(
                            asset,
                            ir,
                            context,
                            asset_findings,
                            self._line_mappers.get(asset.content_hash),
                            mapped_sourcemap if isinstance(mapped_sourcemap, SourceMapInfo) else None,
                            enrichment_events,
                        )
                    )
                    link_event_start = len(enrichment_events)
                    self._module_export_summaries.add(
                        self._analyzer.module_export_summary(
                            asset, ir, context, enrichment_events, asset_findings,
                            self._line_mappers.get(asset.content_hash),
                        )
                    )
                    self._promote_analysis_events(
                        [
                            event
                            for event in enrichment_events
                            if event.get("component") in (CROSS_MODULE_COMPONENT, MODULE_EXPORT_COMPONENT)
                        ]
                        # The member-path summary's notes (its budget, its syntax allowance).
                        + [
                            event
                            for event in enrichment_events[link_event_start:]
                            if event.get("component") not in (CROSS_MODULE_COMPONENT, MODULE_EXPORT_COMPONENT)
                        ]
                    )
            if ir is not None and getattr(ir, "partial", False):
                analysis_partial = True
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
            sourcemap = self._sourcemaps.get(asset.content_hash)
            # The referenced production path loads snapshots in its worker;
            # legacy serial analysis receives restored in-memory maps.
            if isinstance(sourcemap, SourceMapSnapshotReference):
                raise SourceMapUnavailable()
            virtual_findings = self._analyzer._analyze_virtual_sources(
                sourcemap,
                asset.is_first_party,
                asset_findings,
                incomplete_events=virtual_events,
                semantic_sarg_sink=virtual_sarg_materializations,
            )
            for materialization in virtual_sarg_materializations:
                self._retain_semantic_sarg(materialization)
            self._analyzer._absolutize_request_urls(
                virtual_findings, pages, asset.url, virtual_events,
            )
            self._promote_analysis_events(virtual_events)
            for event in virtual_events:
                summary = _virtual_event_summary(event)
                if summary and summary not in asset.parse_errors:
                    asset.parse_errors.append(summary)
            if virtual_findings:
                findings.extend(virtual_findings)
            if ir is not None and self._response_observer.active:
                self._response_observer.observe_script(asset, self._analyzer.technology_summary(
                    asset, content, ir, [*asset_findings, *virtual_findings], sourcemap,
                ))
            if not asset.parse_success or asset.parse_errors:
                self._add_completeness_issue(
                    code="asset_analysis_incomplete",
                    stage=PipelineStage.ANALYZE.value,
                    message="A JavaScript asset was not fully analyzed",
                    affected_count=1,
                    details=(
                        asset_aggregate_issue_details(
                            asset.parse_errors,
                            [*analysis_events, *enrichment_events, *virtual_events],
                        )
                        if asset.parse_success else {}
                    ),
                )

            if analysis_succeeded:
                processed.add(asset.content_hash)
            remote_asset(
                asset, "failed" if not analysis_succeeded
                else "partial" if asset.parse_errors or analysis_partial else "completed",
                incomplete_events=(analysis_events, virtual_events),
            )
            await checkpoint_completed_attempt()

        # Free parse results to release memory
        self._parse_results.clear()

        self._analyze_stage_state = {
            "analyze_complete_hashes": sorted(processed),
            **(finding_groups.checkpoint_state() if finding_groups is not None else {}),
        }
        if checkpoint_enabled and pending_attempts == 0:
            if asset_hashes.issubset(processed):
                self._retry_barriers.discard(
                    PipelineStage.NORMALIZE.value
                )
                self._resolve_restored_retryable_stage(
                    PipelineStage.ANALYZE.value
                )
            await self._store_checkpoint(
                PipelineStage.ANALYZE,
                self._seed_urls,
                assets=assets,
                findings=findings,
                stage_state=self._analyze_stage_state,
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
        sourcemap = self._sourcemaps.get(asset.content_hash)
        if isinstance(sourcemap, SourceMapSnapshotReference):
            raise SourceMapUnavailable()
        self._apply_mappings(
            findings,
            self._line_mappers.get(asset.content_hash),
            sourcemap,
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

    async def _stage_correlate(
        self, findings: list[Finding] | JournalFindings,
    ) -> CorrelationGraph:
        """Build correlation graph."""
        self.progress.start_stage(PipelineStage.CORRELATE, 1)
        journal_backed = (
            type(findings) is JournalFindings
            and _supports_journal_collaborators(self.correlator, self.classifier)
        )
        if type(findings) is JournalFindings and not journal_backed:
            findings = await settled_io(list, findings)
        findings = self._link_module_exports(findings)
        findings = self._link_member_paths(findings)

        # enh2: flag endpoints declared in JS but never called during the crawl (hidden
        # AJAX-reachable surface). Runs before classify so severity bumps are scored. No-op
        # when no runtime baseline was captured (headless off / nothing observed).
        try:
            from bundleInspector.correlator.dormant import (
                annotate_dormant_endpoints,
                prepare_dormant_endpoint_annotator,
            )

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
            if type(findings) is JournalFindings:
                from bundleInspector.correlator.journal import transform_journal

                annotate = prepare_dormant_endpoint_annotator(
                    self._observed_requests, self.config.rules,
                    primary_hosts=primary_hosts,
                    baseline_complete=self._runtime_observation_state == "collected",
                    inconclusive=self._inconclusive_requests,
                ) if findings else None
                dormant_n = 0
                dormant_error = None
                if annotate is not None:
                    def annotate_one(finding: Finding) -> None:
                        nonlocal dormant_n, dormant_error
                        if dormant_error is None:
                            try:
                                dormant_n += annotate(finding)
                            except Exception as error:
                                # Preserve prior row changes and stop further
                                # annotation, matching the list path's catch.
                                dormant_error = error

                    findings = transform_journal(findings, annotate_one)
                    if dormant_error is not None:
                        raise dormant_error
            else:
                dormant_n = annotate_dormant_endpoints(
                    cast(list[Finding], findings), self._observed_requests, self.config.rules,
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

        await self._link_cross_module_flows(findings)

        if type(findings) is JournalFindings:
            from bundleInspector.correlator.journal import correlate_journal

            graph, findings = correlate_journal(self.correlator, findings)
        else:
            graph = self.correlator.correlate(cast(list[Finding], findings))
        self._findings = findings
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

    def _link_module_exports(
        self, findings: list[Finding] | JournalFindings,
    ) -> list[Finding] | JournalFindings:
        """Resolve module-export references across the files of one bundle family (F02-5).

        Runs first in correlation (before any cross-file deduplication or dormant matching): a
        journal is transformed into its next generation, a list in place. Only the summaries the
        analysis of each file produced (this run's and the checkpointed ones) are read; linking
        a resumed job's findings again changes nothing.
        """
        summaries = self._module_export_summaries
        if not len(summaries):
            return findings
        plan = plan_module_export_links(
            summaries, asset_urls=[asset.url for asset in self._assets],
        )
        if plan.rewrites:
            applier = LinkApplier(plan)
            if type(findings) is JournalFindings:
                from bundleInspector.correlator.journal import transform_journal

                findings = transform_journal(findings, applier)
            else:
                for finding in findings:
                    applier(finding)
            if applier.linked:
                logger.info("module_exports_linked", count=applier.linked)
        self._promote_analysis_events(list(plan.events))
        return findings

    def _link_member_paths(
        self, findings: list[Finding] | JournalFindings,
    ) -> list[Finding] | JournalFindings:
        """Resolve global member paths across the scripts of each page (F-03 §9.1 item 4).

        Runs right after module-export linking, from the member-path summaries the link summaries
        of the files carry (this run's and the checkpointed ones): a request one script makes
        with a path another script of the same page writes is re-templated with that value. A
        journal is transformed into its next generation, a list in place; linking a resumed
        job's findings again changes nothing.
        """
        summaries = self._module_export_summaries
        if not len(summaries):
            return findings
        plan = plan_member_path_links(summaries.to_state())
        if plan.rewrites or plan.readers:
            applier = MemberPathApplier(plan)
            if type(findings) is JournalFindings:
                from bundleInspector.correlator.journal import transform_journal

                findings = transform_journal(findings, applier)
            else:
                for finding in findings:
                    applier(finding)
            if applier.linked:
                logger.info("member_paths_linked", count=applier.linked)
        self._promote_analysis_events(list(plan.events))
        return findings

    async def _link_cross_module_flows(self, findings: list[Finding] | JournalFindings) -> None:
        """Append the DOM flows that connect two analyzed ES modules (TNT-08).

        Runs before the correlation graph is built, so a linked flow is correlated, classified
        and reported like every other finding of its file. A flow restored with the findings of
        a resumed job is not added again.
        """
        summaries = self._cross_module_summaries
        if not len(summaries) and not summaries.rejected:
            return
        files = analyzed_files(self._assets)
        min_confidence = self.config.rules.min_confidence
        if type(findings) is JournalFindings:
            flows, events = await settled_io(
                new_cross_module_flows, findings, summaries, files, min_confidence=min_confidence
            )
            if flows:
                await settled_io(findings.extend, flows)
        else:
            flows, events = new_cross_module_flows(
                findings, summaries, files, min_confidence=min_confidence
            )
            findings.extend(flows)
        self._promote_analysis_events(events)
        if flows:
            logger.info("cross_module_flows_linked", count=len(flows))

    async def _stage_classify(
        self,
        findings: list[Finding] | JournalFindings,
        graph: CorrelationGraph,
    ) -> None:
        """Classify risk levels."""
        self.progress.start_stage(PipelineStage.CLASSIFY, len(findings))

        def classify_one(finding: Finding) -> None:
            self.classifier.classify(finding, graph)
            self.progress.update(1)

        if type(findings) is JournalFindings:
            from bundleInspector.correlator.journal import transform_journal

            findings = transform_journal(findings, classify_one)
        else:
            for finding in findings:
                classify_one(finding)
        self._findings = findings

        self.progress.complete_stage()
        logger.info("classify_complete")

    async def _stage_report(
        self,
        seed_urls: list[str],
        assets: list[JSAsset],
        findings: list[Finding] | JournalFindings,
        graph: CorrelationGraph,
        *,
        retain_asset_bodies: bool = True,
    ) -> Report | JournalCommandReport:
        """Generate report."""
        from bundleInspector.storage.finding_store import supports_report_source_reader

        self.progress.start_stage(PipelineStage.REPORT, 1)
        defer_report_sources = (
            not retain_asset_bodies and self._asset_bodies.enabled
            and self._artifact_store is not None
            and supports_report_source_reader(self._finding_store)
        )
        if self._artifact_store is not None:
            for asset in assets:
                try:
                    if defer_report_sources:
                        source = self._asset_bodies.sources.get(asset.id)
                        if source is not None:
                            await source.load(self._artifact_store, asset)
                        raw_map = self._asset_bodies.maps.get(asset.id)
                        if raw_map is not None:
                            await raw_map.load(self._artifact_store, asset)
                    else:
                        await self._asset_bodies.materialize_report(asset, self._artifact_store)
                except (SourceUnavailable, SourceMapUnavailable) as exc:
                    self._add_completeness_issue(
                        code=str(exc), stage=PipelineStage.REPORT.value,
                        message="A stored report source is unavailable", retryable=True,
                        affected_count=1,
                    )
        server_info = self._build_server_info()
        completeness = self._build_completeness()
        issue_warnings = [issue.message for issue in completeness.issues]

        from bundleInspector.core import report_finalizer as finalization
        from bundleInspector.core.journal_report import (
            finalize_journal_report,
            supports_journal_report_finalization,
        )

        journal_finalization = (
            type(findings) is JournalFindings
            and finalize_report is finalization.finalize_report
            and supports_journal_report_finalization()
        )
        journal_storage = (
            journal_finalization
            and "_persist_report" not in vars(self)
            and getattr(self._persist_report, "__func__", None) is _NATIVE_PERSIST_REPORT
            and mark_report_presentation_only is finalization.mark_report_presentation_only
            and supports_journal_report_storage(self._finding_store)
        )
        if type(findings) is JournalFindings and not journal_finalization:
            findings = await settled_io(list, findings)
            self._findings = findings
        report = Report(
            job_id=self.job_id,
            seed_urls=seed_urls,
            config=embed_report_resume_signature(
                self.config.to_report_dict(),
                self._resume_signature,
            ),
            assets=assets,
            findings=[] if type(findings) is JournalFindings else cast(list[Finding], findings),
            correlations=graph.to_correlations(),
            clusters=graph.clusters,
            completed_at=datetime.now(timezone.utc),
            duration_seconds=self.progress.duration,
            # DQ-C06: transient crawl-phase failures that were not frozen as complete -- surface the
            # lost coverage rather than reporting a silent, apparently-finished 0-result.
            warnings=list(dict.fromkeys([*self._crawl_warnings, *issue_warnings])),
            completeness=completeness,
            server_info=server_info,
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
        from bundleInspector.core.report_budget import fit_report_for_projection

        def record_report_fit_issue(**issue: Any) -> None:
            self._add_completeness_issue(stage=PipelineStage.REPORT.value, **issue)

        checkpoint_failures = self._checkpoint_persistence_failures
        terminal_unstored = False

        def disclose_terminal_checkpoint_failure() -> None:
            # The terminal checkpoint is written after the report's completeness was built; when it
            # cannot be stored, the report still discloses that resumability loss (R4-01), and it is
            # not published (below): publication never passes an unstored terminal checkpoint.
            nonlocal terminal_unstored
            if self._checkpoint_persistence_failures == checkpoint_failures:
                return
            terminal_unstored = True
            report.completeness = self._build_completeness()
            finalization.normalize_report_completeness(report)
            report.warnings = list(dict.fromkeys([*report.warnings, _CHECKPOINT_PERSISTENCE_FAILED_MESSAGE]))

        if journal_finalization:
            assert type(findings) is JournalFindings
            from bundleInspector.core.terminal_analysis import capture_terminal_analysis_journal

            _result, findings = finalize_journal_report(report, findings)
            # R2-01b: fit the finalized report into the projection budget before any capture.
            findings, report_fit = fit_report_for_projection(report, findings, record_report_fit_issue)
            # The rewrites above go through the journal: disclose its record-limit rule before capture.
            if self._fold_journal_degradation() or report_fit.changed:
                report.completeness = self._build_completeness()
                finalization.normalize_report_completeness(report)
            self._findings = findings
            remote_analysis(report)
            if self._finding_store is not None:
                from bundleInspector.storage.analysis_finding_journal import (
                    AnalysisFindingLimitError,
                )
                from bundleInspector.storage.report_record_spool import SpoolLimitError

                try:
                    terminal = await settled_io(capture_terminal_analysis_journal, report, findings)
                except (SpoolLimitError, AnalysisFindingLimitError) as error:
                    if isinstance(error, SpoolLimitError) and error.scope != "record":
                        raise
                    if isinstance(error, AnalysisFindingLimitError) and error.reason is None:
                        raise
                    # A final finding over the record limit in its inert form, or an inert copy the
                    # journal quotas leave no room for: the terminal checkpoint cannot hold this
                    # report, so it is not stored (R4-01).
                    self._record_checkpoint_persistence_failure(PipelineStage.ANALYZE.value, error)
                else:
                    await self._store_checkpoint(
                        PipelineStage.ANALYZE, seed_urls, assets=report.assets,
                        findings=findings, terminal_analysis_snapshot=terminal,
                    )
                disclose_terminal_checkpoint_failure()
            if not journal_storage:
                report.findings = await settled_io(list, findings)
                self._findings = report.findings
        else:
            finalize_report(report)
            if defer_report_sources:
                from bundleInspector.core.report_finalizer import finalize_report_for_output

                finalize_report_for_output(report)
            report.compute_summary()
            # R2-01b: fit the finalized report into the projection budget before any capture.
            _fitted, report_fit = fit_report_for_projection(report, report.findings, record_report_fit_issue)
            if report_fit.changed:
                report.completeness = self._build_completeness()
                finalization.normalize_report_completeness(report)
                self._findings = report.findings
            remote_analysis(report)
            if self._finding_store is not None:
                await self._store_checkpoint(
                    PipelineStage.ANALYZE, seed_urls, assets=report.assets,
                    findings=report.findings,
                    terminal_analysis_snapshot=capture_terminal_analysis(report),
                )
                disclose_terminal_checkpoint_failure()
        store_options: _ReportStoreOptions = {}
        if journal_storage:
            assert type(findings) is JournalFindings
            store_options["findings"] = findings
        if defer_report_sources:
            from bundleInspector.reporter.source_session import register_report_sources
            from bundleInspector.storage.report_source_reader import ReportSourceReader

            assert self._artifact_store is not None
            store_options["source_reader"] = ReportSourceReader(
                report, self._artifact_store,
                source_references=self._asset_bodies.sources.values(),
            )
            register_report_sources(report, store_options["source_reader"])
        def disclose_presentation_copy(reason: Literal["persistence_failed", "mcp_publication_unavailable"]) -> None:
            # The presentation-only copy goes through the journal too: what its quotas left out of
            # this report is disclosed in it.
            if self._fold_journal_degradation():
                report.completeness = self._build_completeness()
                finalization.normalize_report_completeness(report)
                mark_report_presentation_only(report, reason=reason)

        if self._storage_owned is False:
            mark_report_presentation_only(
                report,
                reason="mcp_publication_unavailable",
            )
            if journal_storage:
                assert type(findings) is JournalFindings
                _result, findings = finalize_journal_report(
                    report, findings, provision_join_context=False,
                )
                disclose_presentation_copy("mcp_publication_unavailable")
                self._findings = findings
                store_options["findings"] = findings
            if not terminal_unstored:
                await self._persist_report(report, **store_options)
            report_stored = False
        else:
            # Without a stored terminal checkpoint the report is not published; it is reported
            # as presentation-only (`report_persistence_failed`) below.
            report_stored = (
                self._storage_owned is True
                and not terminal_unstored
                and await self._persist_report(report, **store_options)
            )
        from bundleInspector.reporter.journal_command import retain_journal_command_report

        persistence_failed = self._storage_owned is not False and not report_stored
        if persistence_failed:
            mark_report_presentation_only(report, reason="persistence_failed")
            if journal_storage:
                assert type(findings) is JournalFindings
                if await settled_io(findings.journal.has_room, findings.size_bytes, len(findings)):
                    # Revoke per-finding join authority without rebuilding the raw
                    # list. The existing command output prepares its own sanitized
                    # spool when persistence did not publish a reusable generation.
                    _result, findings = finalize_journal_report(
                        report, findings, provision_join_context=False,
                    )
                    disclose_presentation_copy("persistence_failed")
                    self._findings = findings
                else:
                    # The journal quotas leave no room for that copy (they also kept the terminal
                    # checkpoint from being stored): the rows lose their join authority in memory,
                    # as in legacy execution, instead of being left out of the report.
                    report.findings = await settled_io(list, findings)
                    finalize_report(report, provision_join_context=False)
                    findings = report.findings
                    self._findings = findings
                    journal_storage = False
        command_report = (
            retain_journal_command_report(report, findings, allow_unstored=persistence_failed)
            if journal_storage and type(findings) is JournalFindings
            and (report_stored or persistence_failed) else None
        )
        if journal_storage and command_report is None:
            # Public callers still receive a complete native list, allocated
            # only after the journal-backed persistence attempt has settled.
            report.findings = await settled_io(list, findings)
            self._findings = report.findings
        if command_report is None:
            report.compute_summary()

        if defer_report_sources and command_report is None:
            assert self._artifact_store is not None
            from bundleInspector.core.report_finalizer import finalize_report_for_output
            from bundleInspector.reporter.prepared_snapshot import has_prepared_generation
            from bundleInspector.reporter.source_session import report_source_reader

            finalize_report_for_output(report)
            if report_source_reader(report) is None and not has_prepared_generation(report):
                for asset in assets:
                    try:
                        await self._asset_bodies.materialize_report(asset, self._artifact_store)
                    except (SourceUnavailable, SourceMapUnavailable) as exc:
                        self._add_completeness_issue(
                            code=str(exc), stage=PipelineStage.REPORT.value,
                            message="A stored report source is unavailable", retryable=True,
                            affected_count=1,
                        )
                        report.completeness = self._build_completeness()
                report.compute_summary()

        self.progress.update(1)
        self.progress.complete_stage()

        return command_report if command_report is not None else report

    async def _persist_asset(self, asset: JSAsset) -> bool:
        """Persist asset content and metadata before publishing its completion marker."""
        if not self._artifact_store:
            return False

        persisted_bodies = PersistedBodyFallback() if self._asset_bodies.enabled else None
        try:
            stored_asset = await self._asset_bodies.metadata_asset(
                asset, self._artifact_store, self._sourcemaps,
            )
            if asset.id not in self._asset_bodies.sources:
                source_body = asset.content
                await self._artifact_store.store_js(source_body, asset.url)
                if persisted_bodies is not None:
                    persisted_bodies.remember_source(asset, source_body)
            if asset.sourcemap_content:
                map_already_named = bool(asset.sourcemap_hash)
                map_body, map_js_hash = asset.sourcemap_content, asset.content_hash
                asset.sourcemap_hash = asset.sourcemap_hash or await self._artifact_store.store_sourcemap(
                    map_body,
                    map_js_hash,
                )
                stored_asset.sourcemap_hash = asset.sourcemap_hash
                if persisted_bodies is not None and not map_already_named:
                    persisted_bodies.remember_map(asset, map_body, map_js_hash)
            await self._artifact_store.store_asset_meta(stored_asset)
            await self._asset_bodies.release(asset, self._artifact_store, self._sourcemaps)
        except (AtomicCommitError, UnsafePathError, MemoryError):
            raise
        except Exception as e:
            if persisted_bodies is not None:
                persisted_bodies.release(
                    asset, self._asset_bodies.sources, self._asset_bodies.maps,
                )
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

    async def _persist_ast(self, content_hash: str, ast: dict[str, Any]) -> str | bool:
        """Persist a parsed AST before publishing its completion marker."""
        if not self._artifact_store:
            return False

        try:
            return await self._artifact_store.store_ast(ast, content_hash)
        except AstStorageLimit:
            self._retry_barriers.add(PipelineStage.NORMALIZE.value)
            self._add_completeness_issue(
                code=AstStorageLimit.code, stage=PipelineStage.PARSE.value,
                message=AstStorageLimit.message, affected_count=1,
                details={"coverage_preserved": True},
            )
            return False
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
    async def _persist_asset_metadata(self, asset: JSAsset) -> bool:
        """Persist AST-linked metadata before publishing parse completion."""
        if not self._artifact_store:
            return False
        try:
            stored_asset = await self._asset_bodies.metadata_asset(
                asset, self._artifact_store, self._sourcemaps,
            )
            await self._artifact_store.store_asset_meta(stored_asset)
        except (AtomicCommitError, UnsafePathError, MemoryError):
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

    @observe_remote_publication
    async def _persist_report(
        self,
        report: Report,
        *,
        source_reader: ReportSourceReader | None = None,
        findings: JournalFindings | None = None,
    ) -> bool:
        """Persist findings and return whether the authoritative report commit succeeded."""
        finding_store = self._finding_store
        if not finding_store:
            return False
        journal_findings = (
            findings if type(findings) is JournalFindings
            and supports_journal_report_storage(finding_store) else None
        )
        if findings is not None and journal_findings is None:
            report.findings = await settled_io(list, findings)

        finding_batch_size = 16

        def finding_batches() -> Iterable[list[Finding]]:
            if journal_findings is not None:
                iterator = iter(journal_findings)
                while batch := list(islice(iterator, finding_batch_size)):
                    yield batch
                    del batch
            else:
                for offset in range(0, len(report.findings), finding_batch_size):
                    yield report.findings[offset : offset + finding_batch_size]

        for batch in finding_batches():
            for finding, error in await store_finding_copies(finding_store, batch):
                if isinstance(error, (AtomicCommitError, UnsafePathError)):
                    raise error
                logger.warning("finding_store_error", finding_id=finding.id, error=str(error))
            del batch
        try:
            store_options: _ReportSourceOptions = (
                {"source_reader": source_reader} if source_reader is not None else {}
            )
            if journal_findings is not None:
                await finding_store.store_journal_report(report, journal_findings, **store_options)
            else:
                await finding_store.store_report(report, **store_options)
        except (AtomicCommitError, UnsafePathError):
            raise
        except Exception as e:
            logger.warning("report_store_error", report_id=report.id, error=str(e))
            return False
        return True


_NATIVE_PERSIST_REPORT = Orchestrator._persist_report
_JOURNAL_STAGE_PINS = tuple(
    (name, getattr(Orchestrator, name))
    for name in ("_stage_correlate", "_stage_classify", "_stage_report")
)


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

    @observe_remote_run
    async def scan(
        self,
        urls: list[str],
        *,
        retain_asset_bodies: bool = True,
        rate_limiter: AdaptiveRateLimiter | None = None,
        server_probe_cache: ServerProbeCache | None = None,
    ) -> Report | JournalCommandReport:
        """
        Scan URLs for JS security findings.

        Args:
            urls: URLs to scan
            retain_asset_bodies: Keep source bytes in newly generated Reports. Defaults
                to True; False permits stock isolated raw-off consumers to avoid hydration.
            rate_limiter: A limiter to use instead of the run's own. A multi-target run passes
                one process-wide limiter to every sub-job so concurrent sub-jobs that reach the
                same host (a shared CDN) still respect ``crawler.rate_limit`` together. ``None``
                keeps the per-run limiter built from the configuration.
            server_probe_cache: Results of the opted-in server probes that the sub-jobs of a
                multi-target run share, so that an origin of several targets is probed once.

        Returns:
            Report with findings
        """
        if type(retain_asset_bodies) is not bool:
            raise ValueError("retain_asset_bodies must be boolean")
        if rate_limiter is not None and not isinstance(rate_limiter, AdaptiveRateLimiter):
            raise TypeError("rate_limiter must be an AdaptiveRateLimiter")
        # Ensure directories exist
        self.config.ensure_dirs()

        # Resume from the latest stored report when requested
        resumed_report = await self._try_resume_report(urls)
        if resumed_report is not None:
            bind_remote_identity(self.config, urls)
            if self._on_resume:
                self._on_resume(resumed_report)
            return resumed_report

        # Run orchestrator
        orchestrator = Orchestrator(self.config)
        if rate_limiter is not None:
            # Collectors read `orchestrator.rate_limiter` when they are built during the run.
            orchestrator.rate_limiter = rate_limiter
        orchestrator.server_probe_cache = server_probe_cache

        # Attach progress callbacks
        if self._on_stage_start:
            orchestrator.progress.on_stage_start = self._on_stage_start
        if self._on_stage_complete:
            orchestrator.progress.on_stage_complete = self._on_stage_complete
        if self._on_progress:
            orchestrator.progress.on_progress = self._on_progress
        if self._on_stage_detail:
            orchestrator.progress.on_stage_detail = self._on_stage_detail

        return await orchestrator.run(
            urls, **({"retain_asset_bodies": False} if not retain_asset_bodies else {}),
        )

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
                remote_analysis(report)
                remote_terminal("publication", "started")
                try:
                    await FindingStore(
                        job_root, stream_reports=self.config.performance.execution == "isolated",
                        **({
                            "report_package_max_bytes": self.config.performance.report_package_quota_mib * 1024 * 1024,
                        } if self.config.performance.execution == "isolated"
                           and self.config.performance.report_package_enabled else {}),
                    ).store_report(report)
                except (AtomicCommitError, UnsafePathError):
                    remote_terminal("publication", "failed")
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
                    remote_terminal("publication", "failed")
                else:
                    remote_publication_result(report, True)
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
    async def quick_scan(cls, url: str) -> Report | JournalCommandReport:
        """
        Quick scan a single URL with default settings.

        Args:
            url: URL to scan

        Returns:
            Report with findings
        """
        finder = cls()
        return await finder.scan([url])
