"""Opt-in, bounded, source-free performance observations.

CPU spans use inclusive current-thread CPU time, not isolated task CPU time.
Wall attribution is the union of observed spans; phase totals may overlap.
Child durations are separate observations and never extend the parent's wall union.
No sampler, worker transport, successful terminal state, or missing metric is inferred.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, Literal, TypeGuard, cast

from bundleInspector.core.performance_types import (
    AnalysisAsset,
    EstimateObservation,
    ExecutionSnapshot,
    MemoryObservations,
    PhaseAggregate,
    ReservationObservation,
    SampledRss,
    SpanStatus,
    WorkCount,
    WorkerAttempt,
    WorkerExecutionObservations,
    WorkerObservations,
    WorkerTimings,
    WorkObservation,
    WorkScope,
)

if TYPE_CHECKING:
    from bundleInspector.core.resource_admission import (
        AdmissionPolicy,
        MemoryBucket,
        ResourceLease,
        SlotResources,
    )
    from bundleInspector.rules.base import AnalysisContext
    from bundleInspector.storage.worker_transport import TransportWriteSummary

_CounterValues = dict[str, dict[str, int]]
_WorkValues = dict[str, dict[str, WorkCount]]
_ActiveSpan = tuple[int, int, int, str, tuple[str, str] | None, str | None, str | None, tuple[str, str, str] | None]
_EstimateKey = tuple[str | None, str, int | None, int, "MemoryBucket | None", int]

PHASES = (
    "init",
    "crawl",
    "download",
    "collect",
    "normalize",
    "parse",
    "ir",
    "ast_serialize",
    "analyze",
    "rules",
    "detector",
    "annotate",
    "map",
    "virtual_source",
    "correlate",
    "classify",
    "report",
    "output",
    "queue",
    "startup",
    "ipc",
    "wait",
    "work",
    "commit",
    "checkpoint",
    "submit",
    "receive",
    "shutdown",
)
KINDS = ("asset", "pass", "virtual_source")
STATUSES = ("admitted", "completed", "partial", "failed", "cancelled", "not_started")
AXES = ("collection", "analysis", "publication", "output")
COUNTERS = {
    "cache": ("hits", "misses", "bypasses", "evictions", "entries", "reuses"),
    "budget": ("checks", "exhausted", "work", "limit", "rejections"),
    "retries": ("attempts", "succeeded", "failed"),
}
# Closed producer scopes: these are observed subtotals, never all-cache/all-budget coverage.
# Cache values count lookup outcomes and returned cached objects. AST work counts visited
# nodes, limit sums the configured caps of attempted primary builds, and exhausted counts
# those builds that actually hit the node cap. Internal replay/resolver budgets are separate.
COUNTER_SCOPES = {
    "protected_parse_cache.cache": ("cache", ("hits", "misses", "bypasses", "reuses", "evictions")),
    "protected_ir_cache.cache": ("cache", ("hits", "misses", "bypasses", "reuses", "evictions")),
    "protected_static_cache.cache": ("cache", ("hits", "misses", "bypasses", "reuses", "evictions")),
    "public_static_analysis.cache": ("cache", ("hits", "misses", "bypasses", "reuses")),
    "public_static_analysis.ast_nodes": ("budget", ("work", "limit", "exhausted")),
    "isolated_slots.retries": ("retries", ("attempts", "succeeded", "failed")),
    "isolated_slots.admission": ("budget", ("checks", "rejections")),
    "public_static_analysis.context_inventory": ("cache", ("entries",)),
    "protected_cache.inventory": ("cache", ("entries",)),
}
RESOURCES = ("workers", "queue_depth", "ipc_bytes", "spill_bytes")
TRANSPORT_WRITE_FIELDS = (
    "packs_started", "packs_completed", "serialized_payload_bytes", "inline_prepared_bytes",
    "publication_attempts", "published_chunks", "published_bytes", "failed_publications",
    "uncertain_publications",
)
RESERVATION_POLICY_FIELDS = (
    "job_bytes",
    "controller_bytes",
    "worker_bytes",
    "input_multiplier",
    "queue_bytes",
    "spill_bytes",
    "worker_slots",
)
RESERVATION_PEAK_FIELDS = (
    "active_leases",
    "body_bytes",
    "estimated_memory_bytes",
    "spill_reserved_bytes",
)
RESERVATION_RETAINED_FIELDS = (
    "retained_leases",
    "retained_body_bytes",
    "retained_estimated_memory_bytes",
    "retained_spill_reserved_bytes",
    "admission_blocked_runs",
)
FIXED_CODES = frozenset(
    {
        "component_incomplete",
        "rule_execution_error",
        "command_failed",
        "command_cancelled",
        "unobserved_worker_telemetry",
        "invalid_worker_telemetry",
        "worker_cpu_unobserved",
        "resource_sample_unobserved",
        "unobserved_worker_execution",
        "invalid_worker_execution",
        "incomplete_instrumentation",
        "telemetry_write_failed",
        "invalid_label",
        "invalid_value",
        "invalid_metadata",
        "conflicting_metadata",
        "metadata_unobserved",
        "terminal_unobserved",
        "terminal_incomplete",
        "conflicting_terminal",
        "work_unobserved",
        "work_bytes_unobserved",
        "work_terminal_mismatch",
        "memory_unobserved",
        "memory_incomplete",
        "memory_cap_unobserved",
        "resource_unobserved",
        "transport_write_unobserved",
        "transport_write_incomplete",
        "counter_unobserved",
        "checkpoint_unobserved",
        "active_spans",
        "unknown_span",
        "span_limit",
        "component_limit",
        "clock_invalid",
        "thread_cpu_unobserved",
        "details_dropped",
        "unattributed_wall",
        "latency_unobserved",
        "asset_attribution_limit",
    }
)
MAX_EVENTS = 10_000
MAX_EVENT_BYTES = 2_048
MAX_DETAIL_BYTES = 16 * 1024 * 1024
MAX_COMPONENTS = 256
MAX_ACTIVE_SPANS = 10_000
MAX_ANALYSIS_ASSETS = 4096
MAX_ASSET_COMPONENTS = 4096
MEMORY_SAMPLE_INTERVAL_NS = 100_000_000
MAX_MEMORY_SAMPLE_GAP_NS = 1_000_000_000
_CURRENT: ContextVar[PerformanceCollector | None] = ContextVar(
    "bundleinspector_performance_collector", default=None
)
_COUNTER_CAPTURE: ContextVar[_CounterCapture | None] = ContextVar(
    "bundleinspector_worker_counter_capture", default=None,
)


def _integer(value: object) -> TypeGuard[int]:
    return type(value) is int and 0 <= value <= 2**63 - 1


def validate_counter_capture(payload: object) -> _CounterValues:
    """Copy one bounded, source-free worker subtotal only after validating every row."""
    if type(payload) is not dict or len(payload) > len(COUNTER_SCOPES):
        raise ValueError("invalid_worker_counter_capture")
    validated = {}
    for scope, values in payload.items():
        if type(scope) is not str or scope not in COUNTER_SCOPES or type(values) is not dict:
            raise ValueError("invalid_worker_counter_capture")
        names = COUNTER_SCOPES[scope][1]
        if (
            len(values) != len(names)
            or any(type(name) is not str for name in values)
            or values.keys() != set(names)
            or any(not _integer(value) for value in values.values())
        ):
            raise ValueError("invalid_worker_counter_capture")
        validated[scope] = {name: values[name] for name in names}
    return validated


class _CounterCapture:
    """A call-local sink without a collector, locks, labels, or source material."""

    __slots__ = ("_values", "failed")

    def __init__(self) -> None:
        self._values: _CounterValues = {}
        self.failed = False

    def record(self, scope: str, values: dict[str, int]) -> None:
        if self.failed:
            return
        incoming = validate_counter_capture({scope: values})[scope]
        previous = self._values.get(scope, {})
        combined = {
            name: max(previous.get(name, 0), value)
            if COUNTER_SCOPES[scope][0] == "cache" and name == "entries"
            else previous.get(name, 0) + value
            for name, value in incoming.items()
        }
        if any(not _integer(value) for value in combined.values()):
            raise ValueError("invalid_worker_counter_capture")
        self._values[scope] = combined

    def snapshot(self) -> _CounterValues | None:
        return None if self.failed else validate_counter_capture(self._values)


@contextmanager
def capture_counter_observations() -> Iterator[_CounterCapture]:
    """Capture returned-call subtotals; absent producer scopes remain unobserved."""
    capture = _CounterCapture()
    token = _COUNTER_CAPTURE.set(capture)
    try:
        yield capture
    finally:
        _COUNTER_CAPTURE.reset(token)


@contextmanager
def suspend_counter_observations() -> Iterator[None]:
    """Detach inherited sinks independently of optional capture construction."""
    token = _COUNTER_CAPTURE.set(None)
    try:
        yield
    finally:
        _COUNTER_CAPTURE.reset(token)


def _aggregate() -> PhaseAggregate:
    return {"count": 0, "wall_ns": 0, "cpu_ns": 0, "completed": 0, "failed": 0, "cancelled": 0}


class PerformanceCollector:
    """Collect observations only; finish never supplies missing native facts."""

    def __init__(
        self,
        mode: str = "summary",
        metadata: object = None,
        *,
        event_limit: int = MAX_EVENTS,
        detail_bytes_limit: int = MAX_DETAIL_BYTES,
        event_bytes_limit: int = MAX_EVENT_BYTES,
        component_limit: int = MAX_COMPONENTS,
        details: bool = True,
    ) -> None:
        if type(details) is not bool:
            raise ValueError("invalid_performance_details")
        for value, maximum in (
            (event_limit, MAX_EVENTS),
            (detail_bytes_limit, MAX_DETAIL_BYTES),
            (event_bytes_limit, MAX_EVENT_BYTES),
            (component_limit, MAX_COMPONENTS),
        ):
            if not _integer(value) or not 1 <= value <= maximum:
                raise ValueError("invalid_performance_limit")
        self._lock = threading.RLock()
        self._key = secrets.token_bytes(32)
        self.mode = mode if mode in ("summary", "diagnostic") else "summary"
        self._invalid = set() if mode in ("summary", "diagnostic") else {"invalid_label"}
        self._incomplete: set[str] = set()
        self._events: deque[tuple[dict[str, object], int]] = deque()
        self._event_bytes = self._dropped = 0
        self._limits = event_limit, detail_bytes_limit, event_bytes_limit
        self._component_limit = component_limit
        self._details = details
        self._components: dict[tuple[str, str], PhaseAggregate] = {}
        self._analysis_assets: dict[str | None, AnalysisAsset] = {}
        self._asset_components: dict[tuple[str, str, str], PhaseAggregate] = {}
        self._asset_scope_dropped = self._asset_spans_unretained = 0
        self._analysis_asset: ContextVar[str | None] = ContextVar("performance_analysis_asset", default=None)
        self._phases: dict[str, PhaseAggregate | None] = dict.fromkeys(PHASES)
        self._active: dict[object, _ActiveSpan] = {}
        self._peak_active = 0
        self._started = self._union_at = time.perf_counter_ns()
        self._attributed = 0
        self._terminal: dict[str, str | None] = dict.fromkeys(AXES)
        self._work: _WorkValues = {
            kind: {status: {"count": None, "bytes": None} for status in STATUSES} for kind in KINDS
        }
        self._work_scopes: dict[str, WorkScope] = {
            kind: {"active": 0, "closed": False, "incomplete": False, "unscoped": False}
            for kind in KINDS
        }
        self._work_observation: ContextVar[WorkObservation | None] = ContextVar("performance_work_observation", default=None)
        self._counters: dict[str, dict[str, int | None]] = {family: dict.fromkeys(names) for family, names in COUNTERS.items()}
        self._counter_observations: _CounterValues = {}
        self._resources: dict[str, int | None] = dict.fromkeys(RESOURCES)
        self._reservation_observations: dict[tuple[object, ...], ReservationObservation] = {}
        self._estimation_observations: dict[_EstimateKey, EstimateObservation] = {}
        self._worker_attempt_rows: deque[WorkerAttempt] = deque()
        self._worker_attempt_counts: dict[tuple[str, str], int] = {}
        self._worker_attempt_dropped = 0
        self._transport_observations: dict[str, dict[str, int]] = {}
        self._transport_write_observations: dict[str, dict[str, int | None]] = {}
        self._worker_observations: WorkerObservations = {
            "received": 0,
            "missing": 0,
            "call": None,
            "initializer": None,
            "duration_semantics": "child-local wall and inclusive process CPU durations",
            "unobserved_boundaries": [
                "os_startup",
                "executor_queue_wait",
                "request_transport",
                "response_transport",
            ],
        }
        self._worker_execution_observations: WorkerExecutionObservations = {
            "received": 0,
            "missing": 0,
            "phases": dict.fromkeys(PHASES),
            "unfinished_spans": 0,
            "coverage": "returned worker-call subtotals; lost calls remain unobserved",
            "work_semantics": "child pass and virtual-source observations; asset ownership remains in parent",
            "phase_semantics": "child-local inclusive wall and current-thread CPU; phases may overlap and never extend parent wall attribution",
        }
        self._memory: MemoryObservations = {
            "sample_count": 0,
            "peak_process_tree_rss_bytes": None,
            "last_process_tree_rss_bytes": None,
            "process_count": None,
            "cap_bytes": None,
            "first_sample_ns": None,
            "last_sample_ns": None,
            "max_sample_gap_ns": None,
            "complete": None,
            "sample_interval_ns": MEMORY_SAMPLE_INTERVAL_NS,
            "observed_sample_slots": 0,
            "expected_sample_slots": None,
            "missing_sample_slots": None,
        }
        self._last_memory_slot: int | None = None
        self._checkpoint: int | None = None
        self._finished: dict[str, object] | None = None
        self._metadata = self._validate_metadata(metadata)
        self._bound_metadata = {"mode", "schema_revision"}
        if type(metadata) is dict:
            self._bound_metadata.update(
                name
                for name, value in metadata.items()
                if value is not None and self._metadata.get(name) is not None
            )

    def bind_metadata(self, supplied: object) -> None:
        """Bind native facts as they become known without rewriting earlier identity."""
        with self._lock:
            if self._finished is not None:
                return
            if type(supplied) is not dict:
                self._invalid.add("invalid_metadata")
                return
            validated = self._validate_metadata(supplied)
            for name, value in supplied.items():
                if value is None or name not in self._metadata or validated[name] is None:
                    continue
                if name in self._bound_metadata:
                    if self._metadata[name] != validated[name]:
                        self._invalid.add("conflicting_metadata")
                    continue
                self._metadata[name] = validated[name]
                self._bound_metadata.add(name)

    def reference(self, value: object) -> str | None:
        """Return a run-scoped pseudonym; never retain the input or emit the key."""
        if type(value) is str:
            value = value.encode("utf-8", errors="surrogatepass")
        if type(value) is not bytes:
            self.invalidate("invalid_value")
            return None
        return "hmac:" + hmac.new(self._key, value, hashlib.sha256).hexdigest()

    def _analysis_asset_reference(self, file_url: str, file_hash: str) -> str | None:
        """Bind an analyzed input identity without retaining its URL, hash or source."""
        if not self._details:
            return None
        if any(type(value) is not str or not 0 < len(value) <= 16384 for value in (file_url, file_hash)):
            self.invalidate("incomplete_instrumentation")
            return None
        reference = self.reference("analysis-asset:" + json.dumps([file_url, file_hash]))
        if reference is None:
            return None
        with self._lock:
            if reference not in self._analysis_assets:
                if len(self._analysis_assets) >= MAX_ANALYSIS_ASSETS:
                    self._asset_scope_dropped += 1
                    self._invalid.add("asset_attribution_limit")
                    return None
                self._analysis_assets[reference] = {
                    "reference": reference,
                    "location_reference": self.reference("asset-location:" + file_url),
                    "source_reference": self.reference("asset-source:" + file_hash),
                    "passes": {},
                }
        return reference

    def _validate_metadata(self, supplied: object) -> dict[str, str | int | None]:
        supplied = supplied if type(supplied) is dict else {}
        fields = (
            "run_id",
            "schema_revision",
            "mode",
            "engine_revision",
            "package_fingerprint",
            "config_fingerprint",
            "workload_id",
            "workload_manifest_digest",
            "environment_profile",
            "cache_mode",
            "worker_policy",
        )
        result: dict[str, str | int | None] = dict.fromkeys(fields)
        result.update(run_id=secrets.token_hex(16), schema_revision=1, mode=self.mode)
        if any(key not in fields for key in supplied):
            self._invalid.add("invalid_metadata")
        for name, value in supplied.items():
            if name not in fields or value is None:
                continue
            if name in ("mode", "schema_revision"):
                if value != result[name]:
                    self._invalid.add("invalid_metadata")
            elif name in ("run_id", "workload_id", "environment_profile", "worker_policy"):
                if type(value) in (str, bytes) and 0 < len(value) <= 4096:
                    result[name] = self.reference(value)
                else:
                    self._invalid.add("invalid_metadata")
            elif name == "cache_mode":
                if value in (
                    "cold",
                    "warm",
                    "disabled",
                    "resume",
                    "cold-application",
                    "warm-parse-cache",
                    "non-resume",
                ):
                    result[name] = value
                else:
                    self._invalid.add("invalid_metadata")
            else:
                lengths = (40, 64) if name == "engine_revision" else (64,)
                if (
                    type(value) is str
                    and len(value) in lengths
                    and re.fullmatch("[0-9a-fA-F]+", value)
                ):
                    result[name] = value.lower()
                else:
                    self._invalid.add("invalid_metadata")
        return result

    def invalidate(self, code: str) -> None:
        with self._lock:
            self._invalid.add(
                code if type(code) is str and code in FIXED_CODES else "invalid_label"
            )

    def incomplete(self, code: str) -> None:
        with self._lock:
            self._incomplete.add(
                code if type(code) is str and code in FIXED_CODES else "invalid_label"
            )

    def _event(self, event: dict[str, object]) -> None:
        if not self._details or self.mode != "diagnostic":
            return
        size = len(json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode())
        count_limit, byte_limit, item_limit = self._limits
        if size > min(byte_limit, item_limit):
            self._dropped += 1
        else:
            while self._events and (
                len(self._events) >= count_limit or self._event_bytes + size > byte_limit
            ):
                _, removed = self._events.popleft()
                self._event_bytes -= removed
                self._dropped += 1
            self._events.append((event, size))
            self._event_bytes += size
        if self._dropped:
            self._invalid.add("details_dropped")

    def _advance(self, now: int) -> int:
        if now < self._union_at:
            self._invalid.add("clock_invalid")
            now = self._union_at
        if self._active:
            self._attributed += now - self._union_at
        self._union_at = now
        return now

    def start_span(self, phase: str, *, component: object = None) -> object | None:
        with self._lock:
            if self._finished is not None:
                return None
            if type(phase) is not str or phase not in PHASES:
                self._invalid.add("invalid_label")
                return None
            if len(self._active) >= MAX_ACTIVE_SPANS:
                self._invalid.add("span_limit")
                return None
            ref = self.reference(component) if self._details and component is not None else None
            group = (phase, ref) if ref is not None else None
            if group is not None and group not in self._components:
                if len(self._components) < self._component_limit:
                    self._components[group] = _aggregate()
                else:
                    self._invalid.add("component_limit")
                    group = None
            asset_ref = self._analysis_asset.get()
            asset_group = (asset_ref, phase, ref) if asset_ref is not None and ref is not None else None
            if asset_group is not None and asset_group not in self._asset_components:
                if len(self._asset_components) < MAX_ASSET_COMPONENTS:
                    self._asset_components[asset_group] = _aggregate()
                else:
                    self._asset_spans_unretained += 1
                    self._invalid.add("asset_attribution_limit")
                    asset_group = None
            now = self._advance(time.perf_counter_ns())
            token = object()
            self._active[token] = (
                now,
                time.thread_time_ns(),
                threading.get_ident(),
                phase,
                group,
                ref,
                asset_ref,
                asset_group,
            )
            self._peak_active = max(self._peak_active, len(self._active))
            phase_row = self._phases[phase]
            if phase_row is None:
                phase_row = self._phases[phase] = _aggregate()
            phase_row["count"] += 1
            if group is not None:
                self._components[group]["count"] += 1
            if asset_group is not None:
                self._asset_components[asset_group]["count"] += 1
            self._event({
                "event": "span_start", "phase": phase, "component": ref, "at_ns": now,
                **({"asset_reference": asset_ref} if asset_ref is not None else {}),
            })
            return token

    def end_span(self, token: object, status: str = "completed") -> None:
        if token is None:
            return
        with self._lock:
            if self._finished is not None:
                return
            if status not in ("completed", "failed", "cancelled"):
                self._invalid.add("invalid_label")
                status = "failed"
            try:
                start, cpu, thread, phase, group, ref, asset_ref, asset_group = self._active[token]
            except (KeyError, TypeError):
                self._invalid.add("unknown_span")
                return
            now = self._advance(time.perf_counter_ns())
            cpu_elapsed = time.thread_time_ns() - cpu if thread == threading.get_ident() else None
            del self._active[token]
            if cpu_elapsed is None or cpu_elapsed < 0:
                cpu_elapsed = None
                self._invalid.add("thread_cpu_unobserved")
            for row in (
                self._phases[phase],
                self._components.get(group) if group is not None else None,
                self._asset_components.get(asset_group) if asset_group is not None else None,
            ):
                if row is not None:
                    row[cast(SpanStatus, status)] += 1
                    row["wall_ns"] += now - start
                    row["cpu_ns"] = (
                        row["cpu_ns"] + cpu_elapsed
                        if row["cpu_ns"] is not None and cpu_elapsed is not None
                        else None
                    )
            self._event(
                {
                    "event": "span_end",
                    "phase": phase,
                    "component": ref,
                    "status": status,
                    "at_ns": now,
                    "wall_ns": now - start,
                    "cpu_ns": cpu_elapsed,
                    **({"asset_reference": asset_ref} if asset_ref is not None else {}),
                }
            )

    @contextmanager
    def _work_scope(self, kind: str) -> Iterator[Callable[[], None]]:
        """Prove a producer boundary explicitly, not from its return value."""
        state = self._work_scopes[kind]
        observation: WorkObservation = {"kind": kind, "active": True, "complete": False}
        with self._lock:
            state["active"] += 1
        token = self._work_observation.set(observation)
        normal_exit = False

        def mark_complete() -> None:
            with self._lock:
                if observation["active"]:
                    observation["complete"] = True

        try:
            yield mark_complete
            normal_exit = True
        finally:
            with self._lock:
                observation["active"] = False
                state["active"] -= 1
                if normal_exit and observation["complete"]:
                    state["closed"] = True
                else:
                    state["incomplete"] = True
            self._work_observation.reset(token)

    def work(self, kind: str, status: str, count: int = 1, bytes_count: int | None = 0) -> None:
        with self._lock:
            if (
                type(kind) is not str
                or kind not in KINDS
                or type(status) is not str
                or status not in STATUSES
            ):
                self._invalid.add("invalid_label")
                return
            if not _integer(count) or (bytes_count is not None and not _integer(bytes_count)):
                self._invalid.add("invalid_value")
                return
            observation = self._work_observation.get()
            if observation is None or observation["kind"] != kind or not observation["active"]:
                self._work_scopes[kind]["unscoped"] = True
            row = self._work[kind][status]
            first = row["count"] is None
            row["count"] = (row["count"] or 0) + count
            row["bytes"] = (
                (row["bytes"] or 0) + bytes_count
                if bytes_count is not None and (first or row["bytes"] is not None)
                else None
            )
            if row["bytes"] is None:
                self._invalid.add("work_bytes_unobserved")
            asset_ref = None
            try:
                if kind == "pass":
                    asset_ref = self._analysis_asset.get()
                    asset = self._analysis_assets.get(asset_ref)
                    if asset is not None:
                        previous = asset["passes"].get(status)
                        asset["passes"][status] = {
                            "count": (previous["count"] if previous else 0) + count,
                            "bytes": (
                                ((previous["bytes"] or 0) if previous else 0) + bytes_count
                                if bytes_count is not None and (previous is None or previous["bytes"] is not None)
                                else None
                            ),
                        }
            except BaseException:
                self._invalid.add("incomplete_instrumentation")
            self._event(
                {
                    "event": "work",
                    "kind": kind,
                    "status": status,
                    "count": count,
                    "bytes": bytes_count,
                    **({"asset_reference": asset_ref} if asset_ref is not None else {}),
                }
            )

    def terminal(self, axis: str, status: str) -> None:
        with self._lock:
            if status == "complete":
                status = "completed"
            if type(axis) is not str or axis not in AXES or status not in STATUSES[1:]:
                self._invalid.add("invalid_label")
                return
            if self._terminal[axis] not in (None, status):
                self._invalid.add("conflicting_terminal")
            self._terminal[axis] = status
            self._event({"event": "terminal", "axis": axis, "status": status})

    def counter(self, family: str, name: str, amount: int = 1) -> None:
        with self._lock:
            if (
                type(family) is not str
                or family not in COUNTERS
                or type(name) is not str
                or name not in COUNTERS[family]
            ):
                self._invalid.add("invalid_label")
                return
            if not _integer(amount):
                self._invalid.add("invalid_value")
                return
            previous = self._counters[family][name] or 0
            self._counters[family][name] = (
                max(previous, amount) if family == "cache" and name == "entries"
                else previous + amount
            )
            self._event({"event": "counter", "family": family, "name": name, "amount": amount})

    def counter_observation(self, scope: str, values: dict[str, int]) -> None:
        """Add one closed, source-free producer subtotal without filling unknown fields."""
        with self._lock:
            if type(scope) is not str or scope not in COUNTER_SCOPES:
                self._invalid.add("invalid_label")
                return
            family, names = COUNTER_SCOPES[scope]
            if (
                type(values) is not dict
                or values.keys() != set(names)
                or any(not _integer(value) for value in values.values())
            ):
                self._invalid.add("invalid_value")
                return
            row = self._counter_observations.setdefault(scope, dict.fromkeys(names, 0))
            for name in names:
                self.counter(family, name, values[name])
                row[name] = (
                    max(row[name], values[name]) if family == "cache" and name == "entries"
                    else row[name] + values[name]
                )

    def resource(self, name: str, value: int) -> None:
        with self._lock:
            if self._finished is not None:
                return
            if type(name) is not str or name not in RESOURCES:
                self._invalid.add("invalid_label")
            elif not _integer(value):
                self._invalid.add("invalid_value")
            else:
                self._resources[name] = max(self._resources[name] or 0, value)

    def worker_attempt(self, reference: str, attempt: int, stage: str, terminal: str) -> None:
        """Bounded per-attempt identity with unbounded aggregate counts only."""
        with self._lock:
            if self._finished is not None:
                return
            if (
                type(reference) is not str or re.fullmatch(r"hmac:[0-9a-f]{64}", reference) is None
                or type(attempt) is not int or not 0 <= attempt <= 2
                or type(stage) is not str
                or stage not in {"admission", "startup", "dispatch", "work", "transport", "decode", "commit"}
                or type(terminal) is not str
                or terminal not in {"result_received", "failed", "timed_out", "crashed", "cancelled", "aborted"}
            ):
                self._invalid.add("invalid_worker_telemetry")
                return
            key = (stage, terminal)
            self._worker_attempt_counts[key] = self._worker_attempt_counts.get(key, 0) + 1
            if len(self._worker_attempt_rows) >= self._component_limit:
                self._worker_attempt_rows.popleft()
                self._worker_attempt_dropped += 1
            self._worker_attempt_rows.append({
                "reference": reference,
                "attempt_reference": "hmac:" + hmac.new(
                    self._key, f"{reference}:{attempt}".encode("ascii"), hashlib.sha256,
                ).hexdigest(),
                "attempt": attempt, "stage": stage, "terminal": terminal,
            })

    def estimation_observation(self, policy: AdmissionPolicy, lease: ResourceLease, rss: object) -> None:
        """Compare only returned child RSS samples; no fabricated hard-crash peak."""
        with self._lock:
            if self._finished is not None or lease.estimate is None:
                return
            estimate = lease.estimate
            digest = policy.evidence_sha256
            bucket = policy.buckets[estimate.bucket] if estimate.bucket is not None else None
            key = (digest, estimate.basis, estimate.bucket, policy.input_multiplier, bucket, policy.fixed_worker_overhead_bytes)
            row = self._estimation_observations.get(key)
            if row is None:
                if len(self._estimation_observations) >= self._component_limit:
                    self._invalid.add("component_limit")
                    return
                row = self._estimation_observations[key] = {
                    "basis": estimate.basis,
                    "profile_reference": self.reference(digest) if digest is not None else None,
                    "bucket": estimate.bucket,
                    "input_max_bytes": bucket.input_max_bytes if bucket is not None else None,
                    "ast_nodes_max": bucket.ast_nodes_max if bucket is not None else None,
                    "virtual_sources_max": bucket.virtual_sources_max if bucket is not None else None,
                    "measured_bucket_peak_bytes": bucket.observed_peak_bytes if bucket is not None else None,
                    "calibration_samples": bucket.samples if bucket is not None else None,
                    "coefficient_numerator": 5 if bucket is not None else None,
                    "coefficient_denominator": 4 if bucket is not None else None,
                    "fixed_worker_overhead_bytes": policy.fixed_worker_overhead_bytes if bucket is not None else None,
                    "fallback_multiplier": policy.input_multiplier,
                    "attempts": 0, "observed_attempts": 0, "unobserved_attempts": 0,
                    "sampled_exceedances": None, "sampled_peak_rss_bytes": None,
                    "max_estimate_bytes": 0,
                    "max_known_ast_nodes": None, "unknown_ast_node_attempts": 0,
                    "max_known_virtual_sources": None, "unknown_virtual_source_attempts": 0,
                }
            row["attempts"] += 1
            row["max_estimate_bytes"] = max(row["max_estimate_bytes"], estimate.bytes)
            known_sizes: tuple[tuple[int | None, Literal["max_known_ast_nodes", "max_known_virtual_sources"], Literal["unknown_ast_node_attempts", "unknown_virtual_source_attempts"]], ...] = (
                (lease.ast_nodes, "max_known_ast_nodes", "unknown_ast_node_attempts"),
                (lease.virtual_sources, "max_known_virtual_sources", "unknown_virtual_source_attempts"),
            )
            for value, maximum, unknown in known_sizes:
                if _integer(value):
                    row[maximum] = max(row[maximum] or 0, value)
                else:
                    row[unknown] += 1
            valid = (
                type(rss) is dict and rss.keys() == {"samples", "sampled_peak_bytes"}
                and type(rss["samples"]) is int and 0 < rss["samples"] <= 2
                and _integer(rss["sampled_peak_bytes"]) and rss["sampled_peak_bytes"] > 0
            )
            if not valid:
                row["unobserved_attempts"] += 1
                return
            rss = cast(SampledRss, rss)
            row["observed_attempts"] += 1
            row["sampled_peak_rss_bytes"] = max(row["sampled_peak_rss_bytes"] or 0, rss["sampled_peak_bytes"])
            # Fallback reserves a separate idle-worker baseline; measured bucket
            # estimates already contain the configured fixed worker overhead.
            threshold = estimate.bytes + (policy.worker_bytes if estimate.basis == "multiplier_fallback" else 0)
            row["sampled_exceedances"] = (row["sampled_exceedances"] or 0) + int(rss["sampled_peak_bytes"] > threshold)

    def transport_observation(self, direction: str, payload_bytes: int, inline_bytes: int, spill_bytes: int, chunks: int) -> None:
        """Account successful transport payloads without claiming a wire/RSS peak."""
        with self._lock:
            if self._finished is not None:
                return
            if (
                type(direction) is not str or direction not in ("input", "output")
                or any(not _integer(value) for value in (
                    payload_bytes, inline_bytes, spill_bytes, chunks,
                ))
                or payload_bytes == 0
                or (chunks == 0 and (inline_bytes != payload_bytes or spill_bytes != 0))
                or (chunks > 0 and (inline_bytes != 0 or spill_bytes != payload_bytes + 28 * chunks))
            ):
                self._invalid.add("invalid_value")
                return
            row = self._transport_observations.setdefault(direction, {
                "transfers": 0,
                "payload_bytes": 0,
                "inline_payload_bytes": 0,
                "spill_file_bytes": 0,
                "spill_chunks": 0,
                "max_payload_bytes": 0,
            })
            row["transfers"] += 1
            row["payload_bytes"] += payload_bytes
            row["inline_payload_bytes"] += inline_bytes
            row["spill_file_bytes"] += spill_bytes
            row["spill_chunks"] += chunks
            row["max_payload_bytes"] = max(row["max_payload_bytes"], payload_bytes)

    def reservation_observation(
        self, policy: dict[str, int], peaks: dict[str, int], retained: dict[str, int], *,
        estimate_basis: str = "serialized_plus_referenced_input_bytes_times_multiplier", profile_reference: str | None = None,
    ) -> None:
        """Bounded admission estimates; never substitutes for measured resource use."""
        with self._lock:
            if self._finished is not None:
                return
            if (
                type(estimate_basis) is not str or estimate_basis not in {
                    "serialized_plus_referenced_input_bytes_times_multiplier", "measured_bucket_with_multiplier_fallback",
                }
                or (profile_reference is not None and (
                    type(profile_reference) is not str
                    or re.fullmatch(r"hmac:[0-9a-f]{64}", profile_reference) is None
                ))
            ):
                self._invalid.add("invalid_value")
                return
            for supplied, fields in (
                (policy, RESERVATION_POLICY_FIELDS),
                (peaks, RESERVATION_PEAK_FIELDS),
                (retained, RESERVATION_RETAINED_FIELDS),
            ):
                if (
                    type(supplied) is not dict
                    or supplied.keys() != set(fields)
                    or any(not _integer(value) for value in supplied.values())
                ):
                    self._invalid.add("invalid_value")
                    return
            key = tuple(policy[name] for name in RESERVATION_POLICY_FIELDS) + (estimate_basis, profile_reference)
            row = self._reservation_observations.get(key)
            if row is None:
                if len(self._reservation_observations) >= self._component_limit:
                    self._invalid.add("component_limit")
                    return
                row = self._reservation_observations[key] = cast(ReservationObservation, {
                    "scope": "isolated_slots",
                    "estimate_basis": estimate_basis,
                    **({"profile_reference": profile_reference} if profile_reference is not None else {}),
                    "policy": dict(policy),
                    "runs": 0,
                    "peaks": dict.fromkeys(RESERVATION_PEAK_FIELDS, 0),
                    "retained": dict.fromkeys(RESERVATION_RETAINED_FIELDS, 0),
                })
            row["runs"] += 1
            for name, value in peaks.items():
                row["peaks"][name] = max(row["peaks"][name], value)
            for name, value in retained.items():
                row["retained"][name] += value

    def transport_write_observation(self, direction: str, summary: TransportWriteSummary | None) -> None:
        """Merge observed atomic publications; unknown/uncertain bytes are never zero-filled."""
        with self._lock:
            if self._finished is not None:
                return
            if type(direction) is not str or direction not in ("input", "output"):
                self._invalid.add("invalid_label")
                return
            from bundleInspector.storage.worker_transport import transport_write_values

            values = transport_write_values(summary, direction) if summary is not None else None
            row = self._transport_write_observations.setdefault(direction, {
                "attempts": 0, "observed_attempts": 0, "unobserved_attempts": 0,
                **dict.fromkeys(TRANSPORT_WRITE_FIELDS),
            })
            row["attempts"] = (row["attempts"] or 0) + 1
            if values is None:
                row["unobserved_attempts"] = (row["unobserved_attempts"] or 0) + 1
                self._incomplete.add("transport_write_unobserved")
                if summary is not None:
                    self._invalid.add("invalid_value")
                return
            row["observed_attempts"] = (row["observed_attempts"] or 0) + 1
            for name, value in values.items():
                row[name] = (row[name] or 0) + value
            if values["failed_publications"] or values["uncertain_publications"]:
                self._incomplete.add("transport_write_incomplete")

    def _resolved_work(self, kinds: Sequence[str] = KINDS) -> tuple[_WorkValues, set[str]]:
        work = {kind: copy.deepcopy(self._work[kind]) for kind in kinds}
        invalid = set()
        for kind, group in work.items():
            scope = self._work_scopes[kind]
            if (
                scope["closed"] and not scope["active"]
                and not scope["incomplete"] and not scope["unscoped"]
            ):
                for row in group.values():
                    if row["count"] is None:
                        row["count"] = row["bytes"] = 0
            for field in ("count", "bytes"):
                values = [group[status][field] for status in STATUSES]
                if all(value is not None for value in values) and values[0] != sum(cast(list[int], values[1:])):
                    invalid.add("work_terminal_mismatch")
        return work, invalid

    def _worker_execution_snapshot(self) -> ExecutionSnapshot:
        """Export raw child facts without adding whole-run receipt requirements."""
        from bundleInspector.core.worker_execution_observations import EXECUTION_KINDS

        with self._lock:
            _work, invalid = self._resolved_work(EXECUTION_KINDS)
            invalid.update(self._invalid)
            if self._active:
                invalid.add("active_spans")
            return {
                "schema_revision": 1,
                "work": {kind: copy.deepcopy(self._work[kind]) for kind in EXECUTION_KINDS},
                "work_scopes": {
                    kind: self._work_scopes[kind].copy() for kind in EXECUTION_KINDS
                },
                "phases": copy.deepcopy(self._phases),
                "active_span_count": len(self._active),
                "invalid_codes": sorted(invalid),
                "incomplete_codes": sorted(self._incomplete),
            }

    def worker_execution_observation(self, payload: object) -> None:
        """Merge validated child work; keep child phase time outside parent clocks."""
        from bundleInspector.core.worker_execution_observations import (
            EXECUTION_KINDS,
            validate_worker_execution_observation,
        )

        with self._lock:
            if self._finished is not None:
                return

            def missing(*, invalid: bool = False) -> None:
                self._worker_execution_observations["missing"] += 1
                self._incomplete.add("unobserved_worker_execution")
                if invalid:
                    self._invalid.add("invalid_worker_execution")
                for kind in EXECUTION_KINDS:
                    self._work_scopes[kind]["incomplete"] = True

            if payload is None:
                missing()
                return

            def add(left: int, right: int) -> int:
                value = left + right
                if not _integer(value):
                    raise ValueError("invalid_worker_execution_sum")
                return value

            try:
                incoming = validate_worker_execution_observation(payload)
                work = {kind: copy.deepcopy(self._work[kind]) for kind in EXECUTION_KINDS}
                scopes = {kind: self._work_scopes[kind].copy() for kind in EXECUTION_KINDS}
                observed = copy.deepcopy(self._worker_execution_observations)
                observed["received"] = add(observed["received"], 1)
                observed["unfinished_spans"] = add(
                    observed["unfinished_spans"], incoming["active_span_count"]
                )
                for kind in EXECUTION_KINDS:
                    source_scope = incoming["work_scopes"][kind]
                    scope = scopes[kind]
                    scope["closed"] |= source_scope["closed"]
                    scope["unscoped"] |= source_scope["unscoped"]
                    # No producer scope is absence of coverage, not proof of zero work.
                    scope["incomplete"] |= (
                        not source_scope["closed"] or bool(source_scope["active"])
                        or source_scope["incomplete"] or source_scope["unscoped"]
                    )
                    for status, source in incoming["work"][kind].items():
                        if source["count"] is None:
                            continue
                        target = work[kind][status]
                        first = target["count"] is None
                        target["count"] = add(target["count"] or 0, source["count"])
                        target["bytes"] = (
                            add(target["bytes"] or 0, source["bytes"])
                            if source["bytes"] is not None and (first or target["bytes"] is not None)
                            else None
                        )
                for phase, phase_source in incoming["phases"].items():
                    if phase_source is None:
                        continue
                    phase_target = observed["phases"][phase]
                    if phase_target is None:
                        observed["phases"][phase] = phase_source.copy()
                    else:
                        for name in ("count", "wall_ns", "completed", "failed", "cancelled"):
                            phase_target[name] = add(phase_target[name], phase_source[name])
                        phase_target["cpu_ns"] = (
                            add(phase_target["cpu_ns"], phase_source["cpu_ns"])
                            if phase_target["cpu_ns"] is not None and phase_source["cpu_ns"] is not None
                            else None
                        )
            except Exception:
                missing(invalid=True)
                return
            # No mutable aggregate changes until all rows and additions have passed.
            self._work.update(work)
            self._work_scopes.update(scopes)
            self._worker_execution_observations = observed
            self._invalid.update(incoming["invalid_codes"])
            self._incomplete.update(incoming["incomplete_codes"])
            if incoming["active_span_count"]:
                self._invalid.add("active_spans")
            if any(
                row["count"] is not None and row["bytes"] is None
                for group in incoming["work"].values() for row in group.values()
            ):
                self._invalid.add("work_bytes_unobserved")

    def worker_missing(self) -> None:
        """Record an attempted task whose child timing did not reach the parent."""
        with self._lock:
            if self._finished is not None:
                return
            self._worker_observations["missing"] += 1
            self._incomplete.add("unobserved_worker_telemetry")

    def worker_observation(self, reference: str, timings: object) -> None:
        """Merge finite child durations without inventing parent-clock intervals.

        A returned callable may contain a partial analysis result. These counts
        describe timing observations, not successful assets or analysis terminals.
        Initializer timing is sent with the first successful task in that process;
        its absence on a later task does not mean zero startup cost.
        """
        with self._lock:
            if self._finished is not None:
                return
            valid = (
                type(reference) is str
                and re.fullmatch(r"hmac:[0-9a-f]{64}", reference) is not None
                and type(timings) is dict
                and all(type(key) is str for key in timings)
                and timings.keys() == {"call", "initializer"}
            )
            if valid:
                for row in cast(dict[str, object], timings).values():
                    if row is not None and not (
                        type(row) is dict
                        and all(type(key) is str for key in row)
                        and row.keys() == {"wall_ns", "cpu_ns"}
                        and _integer(row["wall_ns"])
                        and (row["cpu_ns"] is None or _integer(row["cpu_ns"]))
                    ):
                        valid = False
                        break
            if not valid:
                self._invalid.add("invalid_worker_telemetry")
                self.worker_missing()
                return
            timings = cast(WorkerTimings, timings)
            observed = self._worker_observations
            observed["received"] += 1
            self._incomplete.add("unobserved_worker_telemetry")
            if timings["call"] is None:
                self.worker_missing()
            for boundary in ("call", "initializer"):
                row = timings[boundary]
                if row is None:
                    continue
                aggregate = observed[boundary]
                if aggregate is None:
                    aggregate = observed[boundary] = {"count": 0, "wall_ns": 0, "cpu_ns": 0}
                aggregate["count"] += 1
                aggregate["wall_ns"] += row["wall_ns"]
                aggregate["cpu_ns"] = (
                    aggregate["cpu_ns"] + row["cpu_ns"]
                    if aggregate["cpu_ns"] is not None and row["cpu_ns"] is not None
                    else None
                )
                if row["cpu_ns"] is None:
                    self._incomplete.add("worker_cpu_unobserved")
                self._event(
                    {
                        "event": "worker_duration",
                        "boundary": boundary,
                        "reference": reference,
                        "wall_ns": row["wall_ns"],
                        "cpu_ns": row["cpu_ns"],
                    }
                )

    def memory_cap(self, bytes_count: int) -> None:
        with self._lock:
            if not _integer(bytes_count) or bytes_count == 0:
                self._invalid.add("invalid_value")
            else:
                self._memory["cap_bytes"] = bytes_count

    def memory_sample(self, rss_bytes: int, *, timestamp_ns: int | None = None, process_count: int | None = None, complete: bool = True) -> None:
        with self._lock:
            now = time.perf_counter_ns() if timestamp_ns is None else timestamp_ns
            if not _integer(rss_bytes) or not _integer(now) or type(complete) is not bool:
                self._invalid.add("invalid_value")
                return
            if process_count is not None and (not _integer(process_count) or process_count < 1):
                self._invalid.add("invalid_value")
                return
            memory = self._memory
            previous = memory["last_sample_ns"]
            if now < self._started or (previous is not None and now < previous):
                self._invalid.add("clock_invalid")
                return
            memory["sample_count"] += 1
            memory["first_sample_ns"] = now if previous is None else memory["first_sample_ns"]
            memory["last_sample_ns"] = now
            memory["max_sample_gap_ns"] = (
                max(memory["max_sample_gap_ns"] or 0, now - previous)
                if previous is not None
                else now - self._started
            )
            slot = (now - self._started) // MEMORY_SAMPLE_INTERVAL_NS
            if slot != self._last_memory_slot:
                memory["observed_sample_slots"] += 1
                self._last_memory_slot = slot
            memory["peak_process_tree_rss_bytes"] = max(
                memory["peak_process_tree_rss_bytes"] or 0, rss_bytes
            )
            memory["last_process_tree_rss_bytes"] = rss_bytes
            memory["process_count"] = process_count
            observed = complete and process_count is not None
            memory["complete"] = observed if previous is None else memory["complete"] and observed
            self._event(
                {
                    "event": "memory",
                    "at_ns": now,
                    "rss_bytes": rss_bytes,
                    "process_count": process_count,
                    "complete": observed,
                }
            )

    def checkpoint(self, generation: int) -> None:
        with self._lock:
            if not _integer(generation) or (
                self._checkpoint is not None and generation < self._checkpoint
            ):
                self._invalid.add("invalid_value")
            else:
                self._checkpoint = generation

    def finish(self) -> dict[str, object]:
        with self._lock:
            if self._finished is not None:
                return copy.deepcopy(self._finished)
            ended = self._advance(time.perf_counter_ns())
            elapsed = ended - self._started
            memory = self._memory
            if memory["last_sample_ns"] is not None:
                if memory["last_sample_ns"] > ended:
                    self._invalid.add("clock_invalid")
                    memory["complete"] = False
                memory["max_sample_gap_ns"] = max(
                    memory["max_sample_gap_ns"] or 0, ended - memory["last_sample_ns"]
                )
                expected = elapsed // MEMORY_SAMPLE_INTERVAL_NS + 1
                missing = max(0, expected - memory["observed_sample_slots"])
                memory["expected_sample_slots"] = expected
                memory["missing_sample_slots"] = missing
                if (
                    (memory["max_sample_gap_ns"] or 0) > MAX_MEMORY_SAMPLE_GAP_NS
                    or missing * 100 > expected
                ):
                    memory["complete"] = False
            work, work_invalid = self._resolved_work()
            self._invalid.update(work_invalid)
            checks = {
                "metadata_unobserved": any(value is None for value in self._metadata.values()),
                "terminal_unobserved": any(value is None for value in self._terminal.values()),
                "terminal_incomplete": any(
                    value not in (None, "completed") for value in self._terminal.values()
                ),
                "work_unobserved": any(
                    row["count"] is None for group in work.values() for row in group.values()
                )
                or any(
                    scope["active"] or scope["incomplete"] for scope in self._work_scopes.values()
                ),
                "memory_unobserved": self._memory["sample_count"] == 0,
                "memory_incomplete": self._memory["complete"] is False,
                "memory_cap_unobserved": self._memory["cap_bytes"] is None,
                "resource_unobserved": any(value is None for value in self._resources.values()),
                "counter_unobserved": any(
                    value is None for group in self._counters.values() for value in group.values()
                ),
                "checkpoint_unobserved": self._checkpoint is None,
                "active_spans": bool(self._active),
                "unattributed_wall": elapsed > 0 and self._attributed * 100 < elapsed * 95,
                "latency_unobserved": any(
                    self._phases[name] is None
                    for name in ("queue", "startup", "ipc", "wait", "work", "commit")
                ),
            }
            self._invalid.update(code for code, invalid in checks.items() if invalid)
            self._finished = {
                "schema": "RunPerformanceReceipt/v1",
                "metadata": self._metadata,
                "mode": self.mode,
                "started_monotonic_ns": self._started,
                "ended_monotonic_ns": ended,
                "elapsed_wall_ns": elapsed,
                "attributed_wall_ns": self._attributed,
                "unattributed_wall_ns": max(0, elapsed - self._attributed),
                "cpu_semantics": "inclusive current-thread CPU; not isolated task CPU",
                "terminal": self._terminal,
                "work": work,
                "phases": self._phases,
                "components": [
                    {"phase": phase, "reference": ref, **row}
                    for (phase, ref), row in self._components.items()
                ],
                "asset_attribution": {
                    "assets": list(self._analysis_assets.values()),
                    "components": [
                        {"asset_reference": asset_ref, "phase": phase, "reference": ref, **row}
                        for (asset_ref, phase, ref), row in self._asset_components.items()
                    ],
                    "limits": {"assets": MAX_ANALYSIS_ASSETS, "components": MAX_ASSET_COMPONENTS},
                    "dropped_scopes": self._asset_scope_dropped,
                    "unretained_spans": self._asset_spans_unretained,
                    "semantics": "observed in-process rule-engine inputs identified by run-scoped URL/hash pseudonyms; virtual sources are distinct inputs; no skipped, resumed or child-worker costs are inferred",
                },
                **self._counters,
                "counter_semantics": {
                    "cache.entries": "maximum sampled retained inventory in any one instrumented cache scope; not a simultaneous or global cache total",
                    "public_static_analysis.context_inventory": "retained native analysis-cache entry in one current AnalysisContext",
                    "protected_cache.inventory": "retained .pcache file candidates during a complete locked quota enumeration; includes candidates not yet authenticated",
                    "isolated_slots.admission": "actual worker-slot, memory and spill hard-cap comparisons; backpressure waits and unexecuted checks are excluded",
                },
                "counter_observations": [
                    {"scope": scope, "family": COUNTER_SCOPES[scope][0], "values": values}
                    for scope, values in sorted(self._counter_observations.items())
                ],
                "memory": self._memory,
                "resources": {"max_" + name: value for name, value in self._resources.items()},
                "resource_semantics": {
                    "workers": "simultaneously live owned worker processes at ready/cleanup boundaries",
                    "queue_depth": "simultaneously waiting admission requests, excluding active leases",
                    "ipc_bytes": "simultaneously retained inline input/output serialized bytes at parent boundaries; excludes framing and transport buffers",
                    "spill_bytes": "sampled simultaneous retained sealed chunk file lengths; excludes temporary files and filesystem allocation",
                },
                "resource_reservations": list(self._reservation_observations.values()),
                "estimation_observations": {
                    "rss_semantics": "returned child entry/exit RSS samples; exceedance is evidence, absence of exceedance does not establish a peak bound",
                    "profile_semantics": "explicit validated configuration; calibration evidence is supplied externally, never generated by this run",
                    "rows": list(self._estimation_observations.values()),
                },
                "transport_observations": [
                    {
                        "scope": "isolated_slots",
                        "direction": direction,
                        "boundary": "packed" if direction == "input" else "validated_unpack",
                        "coverage": "successful_payloads_only",
                        "byte_semantics": "serialized payload and logical sealed-file bytes; excludes IPC framing, temporary copies and filesystem allocation",
                        **values,
                    }
                    for direction, values in sorted(self._transport_observations.items())
                ],
                "transport_write_observations": [
                    {
                        "scope": "isolated_slots",
                        "direction": direction,
                        "boundary": "parent_pack" if direction == "input" else "returned_child_pack",
                        "coverage": "observed_pack_boundaries_only",
                        "byte_semantics": "cumulative serialized payload/inline preparation and successful atomic encrypted-chunk publication bytes; excludes IPC framing, filesystem allocation and temporary copies",
                        "complete": (
                            values["unobserved_attempts"] == 0
                            and (values["observed_attempts"] or 0) > 0
                            and values["failed_publications"] == 0
                            and values["uncertain_publications"] == 0
                        ),
                        **{
                            {
                                "published_bytes": "encrypted_published_bytes",
                                "published_chunks": "encrypted_published_chunks",
                            }.get(name, name): value
                            for name, value in values.items()
                        },
                    }
                    for direction, values in sorted(self._transport_write_observations.items())
                ],
                "executor_observations": (
                    {
                        "scope": "isolated_slots",
                        "queue": "admission serialization-lock and memory/spill-budget waits",
                        "startup": "parent slot setup through worker ready response",
                        "ipc": "parent dispatch/result boundaries including packing, decoding and polling",
                        "work": "parent observation between running and finished signals",
                        "wait": "parent commit-writer lock wait",
                        "commit": "result callback duration; completion alone is not durable ACK",
                        "shutdown": "owned slot cleanup and exit verification",
                        "retry_success": "retry returned without executor error; not semantic completeness",
                        "retry_terminals": "cancelled/in-flight retries have no succeeded or failed count",
                    }
                    if "isolated_slots.retries" in self._counter_observations
                    else None
                ),
                "worker_observations": self._worker_observations,
                "worker_attempts": {
                    "rows": list(self._worker_attempt_rows),
                    "dropped_rows": self._worker_attempt_dropped,
                    "counts": [
                        {"stage": stage, "terminal": terminal, "count": count}
                        for (stage, terminal), count in sorted(self._worker_attempt_counts.items())
                    ],
                },
                "worker_execution_observations": self._worker_execution_observations,
                "checkpoint_generation": self._checkpoint,
                "incomplete_codes": sorted(self._incomplete),
                "events": [event for event, _size in self._events],
                "event_count": len(self._events),
                "event_bytes": self._event_bytes,
                "dropped_events": self._dropped,
                "active_span_count": len(self._active),
                "peak_active_spans": self._peak_active,
                "valid": not self._invalid and not self._incomplete,
                "invalid_reasons": sorted(self._invalid | self._incomplete),
            }
            self._finished = copy.deepcopy(self._finished)
            return copy.deepcopy(self._finished)


def current_collector() -> PerformanceCollector | None:
    return _CURRENT.get()


@contextmanager
def observe_analysis_asset(context: AnalysisContext) -> Iterator[None]:
    """Bind one native rule invocation; optional setup/restore cannot replace it."""
    collector = token = None
    previous = None
    previous_known = False
    restore_by_set = False
    try:
        collector = current_collector()
        if collector is not None and collector._details:
            previous = collector._analysis_asset.get()
            previous_known = True
            reference = collector._analysis_asset_reference(context.file_url, context.file_hash)
            token = collector._analysis_asset.set(reference)
    except BaseException:
        if collector is not None:
            try:
                collector.invalidate("incomplete_instrumentation")
            except BaseException:
                pass
            if previous_known:
                # An inner input with unknown attribution must not inherit its
                # caller's identity. A context hook may have set before raising.
                restore_by_set = True
                try:
                    collector._analysis_asset.set(None)
                except BaseException:
                    pass
    try:
        yield
    finally:
        if collector is not None and (token is not None or restore_by_set):
            try:
                if restore_by_set:
                    collector._analysis_asset.set(previous)
                elif token is not None:
                    collector._analysis_asset.reset(token)
            except BaseException:
                try:
                    collector.invalidate("incomplete_instrumentation")
                except BaseException:
                    pass
                try:
                    collector._analysis_asset.set(previous)
                except BaseException:
                    pass


def record_counter_observation(scope: str, **values: int) -> None:
    """Optional observations must never replace a native result, failure or cancellation."""
    capture = _COUNTER_CAPTURE.get()
    if capture is not None:
        try:
            capture.record(scope, values)
        except BaseException:
            capture.failed = True
        return
    collector = current_collector()
    if collector is None:
        return
    try:
        collector.counter_observation(scope, values)
    except BaseException:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass


def record_resource_observation(name: str, value: int) -> None:
    collector = current_collector()
    if collector is not None:
        try:
            collector.resource(name, value)
        except BaseException:
            try:
                collector.incomplete("incomplete_instrumentation")
            except BaseException:
                pass


def record_reservation_observation(resources: SlotResources) -> None:
    collector = current_collector()
    if collector is None:
        return
    try:
        if resources.policy.buckets:
            collector.reservation_observation(
                *resources.reservation_snapshot(),
                estimate_basis="measured_bucket_with_multiplier_fallback",
                profile_reference=collector.reference(resources.policy.evidence_sha256),
            )
        else:
            collector.reservation_observation(*resources.reservation_snapshot())
    except BaseException:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass


def record_transport_observation(transfer: object) -> None:
    """Call only after a successful pack or authenticated, validated unpack."""
    collector = current_collector()
    if collector is None:
        return
    try:
        from bundleInspector.storage.worker_transport import Transfer

        if type(transfer) is not Transfer:
            collector.invalidate("invalid_value")
            return
        inline_bytes = len(transfer.inline) if type(transfer.inline) is bytes else 0
        spill_bytes = transfer.size + 28 * transfer.count if transfer.count else 0
        collector.transport_observation(
            transfer.direction, transfer.size, inline_bytes, spill_bytes, transfer.count,
        )
    except BaseException:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass


def record_transport_write_observation(direction: str, summary: TransportWriteSummary | None) -> None:
    """A None summary records an expected child boundary whose observation was lost."""
    collector = current_collector()
    if collector is None:
        return
    try:
        collector.transport_write_observation(direction, summary)
    except BaseException:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass


@contextmanager
def observed_span(phase: str, *, component: object) -> Iterator[None]:
    """Fail-open instrumentation for resource and executor lifecycle boundaries."""
    collector = current_collector()
    if collector is None:
        yield
        return
    token = None
    try:
        token = collector.start_span(phase, component=component)
    except BaseException:
        try:
            collector.invalidate("incomplete_instrumentation")
        except BaseException:
            pass
    status = "completed"
    try:
        yield
    except BaseException as error:
        status = (
            "cancelled"
            if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt))
            else "failed"
        )
        raise
    finally:
        if token is not None:
            try:
                collector.end_span(token, status=status)
            except BaseException:
                try:
                    collector.invalidate("incomplete_instrumentation")
                except BaseException:
                    pass


@asynccontextmanager
async def observed_lock(lock: asyncio.Lock, phase: str, *, component: object) -> AsyncIterator[None]:
    """Measure acquisition only, preserving cancellation and lock ownership."""
    with observed_span(phase, component=component):
        await lock.acquire()
    try:
        yield
    finally:
        lock.release()


@contextmanager
def activate_collector(collector: PerformanceCollector | None) -> Iterator[PerformanceCollector | None]:
    token = _CURRENT.set(collector)
    try:
        yield collector
    finally:
        _CURRENT.reset(token)


@contextmanager
def measured_span(phase: str, *, component: object = None) -> Iterator[None]:
    """Preserve native work even when optional start/end observation fails."""
    with observed_span(phase, component=component):
        yield
