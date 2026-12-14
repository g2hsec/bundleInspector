"""Estimated-memory admission and bounded transport for isolated worker slots.

Reservations are policy estimates, NOT measured RSS or an OS hard limit. At most
one candidate is sized for admission; no serialized waiting-body copy is kept.
The caller may still own a collected asset list and accumulated final findings.
"""

from __future__ import annotations

import asyncio
import pickle
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ParamSpec, TypeVar

from bundleInspector.core.performance_metrics import (
    current_collector,
    observed_lock,
    observed_span,
    record_counter_observation,
    record_resource_observation,
    record_transport_observation,
    record_transport_write_observation,
)
from bundleInspector.storage.worker_transport import (
    Transfer,
    Transport,
    TransportCleanupError,
    TransportPolicy,
    WorkerResourceError,
    bounded_dumps,
    bounded_size,
    capture_transport_writes,
)

_Params = ParamSpec("_Params")
_Result = TypeVar("_Result")


async def settled_io(
    function: Callable[_Params, _Result], *args: _Params.args, **kwargs: _Params.kwargs,
) -> _Result:
    """Do not delete files or admit replacements while a cancelled I/O thread runs."""
    work = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))
    cancelled = False
    while not work.done():
        try:
            await asyncio.shield(work)
        except asyncio.CancelledError:
            cancelled = True
    try:
        result = work.result()
    except TransportCleanupError:
        # An uncertain cleanup must remain visible even when cancellation was
        # delivered while the owning I/O thread was settling.
        raise
    except BaseException:
        if cancelled:
            raise asyncio.CancelledError from None
        raise
    if cancelled:
        raise asyncio.CancelledError
    return result


@dataclass(frozen=True)
class MemoryBucket:
    input_max_bytes: int
    observed_peak_bytes: int
    samples: int
    ast_nodes_max: int | None = None
    virtual_sources_max: int | None = None

    def __post_init__(self) -> None:
        for name in ("input_max_bytes", "observed_peak_bytes", "samples"):
            if type(getattr(self, name)) is not int or not 0 < getattr(self, name) <= (2**63 - 1) // 2:
                raise ValueError("invalid_memory_bucket")
        for name in ("ast_nodes_max", "virtual_sources_max"):
            value = getattr(self, name)
            if value is not None and (type(value) is not int or not 0 <= value <= 2**63 - 1):
                raise ValueError("invalid_memory_bucket")


@dataclass(frozen=True)
class MemoryEstimate:
    bytes: int
    basis: str
    bucket: int | None = None


@dataclass(frozen=True)
class AdmissionPolicy:
    job_bytes: int = 8192 * 1024 * 1024
    controller_bytes: int = 512 * 1024 * 1024
    worker_bytes: int = 256 * 1024 * 1024
    input_multiplier: int = 32
    queue_bytes: int = 64 * 1024 * 1024
    spill_bytes: int = 8192 * 1024 * 1024
    buckets: tuple[MemoryBucket, ...] = ()
    fixed_worker_overhead_bytes: int = 0
    evidence_sha256: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "job_bytes",
            "controller_bytes",
            "worker_bytes",
            "input_multiplier",
            "queue_bytes",
            "spill_bytes",
        ):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise ValueError(f"{name}_must_be_positive_integer")
        if (
            type(self.buckets) is not tuple or len(self.buckets) > 64
            or any(type(bucket) is not MemoryBucket for bucket in self.buckets)
            or type(self.fixed_worker_overhead_bytes) is not int
            or not 0 <= self.fixed_worker_overhead_bytes <= (2**63 - 1) // 2
            or (self.buckets and (
                type(self.evidence_sha256) is not str
                or re.fullmatch(r"[0-9a-f]{64}", self.evidence_sha256) is None
            ))
        ):
            raise ValueError("invalid_admission_profile")
        sizes = [bucket.input_max_bytes for bucket in self.buckets]
        if sizes != sorted(set(sizes)):
            raise ValueError("invalid_admission_bucket_order")

    def slot_count(self, requested: int) -> int:
        return max(0, min(requested, (self.job_bytes - self.controller_bytes) // self.worker_bytes))

    def estimate(
        self, input_bytes: int, *, ast_nodes: int | None = None, virtual_sources: int | None = None,
    ) -> MemoryEstimate:
        for index, bucket in enumerate(self.buckets):
            if input_bytes > bucket.input_max_bytes:
                continue
            if any(
                limit is not None and (type(actual) is not int or actual < 0 or actual > limit)
                for actual, limit in (
                    (ast_nodes, bucket.ast_nodes_max), (virtual_sources, bucket.virtual_sources_max),
                )
            ):
                continue
            return MemoryEstimate(
                (bucket.observed_peak_bytes * 5 + 3) // 4 + self.fixed_worker_overhead_bytes,
                "measured_bucket", index,
            )
        return MemoryEstimate(input_bytes * self.input_multiplier, "multiplier_fallback")


@dataclass(frozen=True)
class ResourceCall:
    transport: Transport
    owner: str
    transfer: Transfer
    observe_transport: bool = False
    observe_admission: bool = False
    worker_reference: str | None = None


@dataclass(frozen=True)
class ResourceLease:
    call: ResourceCall
    body: int
    memory: int
    spill: int
    estimate: MemoryEstimate | None = None
    ast_nodes: int | None = None
    virtual_sources: int | None = None


@dataclass(frozen=True)
class ReferencedPayload:
    """Trusted task plus bytes it will hydrate beyond the serialized message."""

    value: Any
    source_bytes: int
    ast_nodes: int | None = None
    virtual_sources: int | None = None
    # F-05 §10: an input over the memory budget is admitted to run alone instead of refused (a
    # first-party asset collected without the default limits); the worker memory limit still holds.
    solo: bool = False


def initialize_bounded_worker(serialized: bytes, observe_initializer: bool = False) -> bool:
    # This small bootstrap is supplied by the parent over the trusted spawn
    # channel. Do not expose it as a public or file-based deserialization API.
    initializer, initargs = pickle.loads(serialized)
    observed_initializer = None
    if observe_initializer is True:
        try:
            from bundleInspector.core.performance_worker import _initialize_worker

            observed_initializer = _initialize_worker
        except BaseException:
            pass
    if observed_initializer is None:
        initializer(*initargs)
    else:
        # Observation starts after native deserialization, as before. Its flag
        # travels outside the native initializer bytes and their unchanged cap.
        observed_initializer(initializer, initargs)
    return observe_initializer is True and observed_initializer is None


class SlotResources:
    def __init__(
        self,
        *,
        workers: int,
        policy: AdmissionPolicy,
        transport_policy: TransportPolicy,
        parent: Path,
    ) -> None:
        self.policy = policy
        self.transport_policy = transport_policy
        self.workers = policy.slot_count(workers)
        self.parent = parent
        self.transport: Transport | None = None
        self._prepare = asyncio.Lock()
        self._changed = asyncio.Condition()
        self.active = self.body = self.memory = self.spill = 0
        self.peak_active = self.peak_body = self.peak_memory = self.peak_spill = 0
        self._poisoned = False
        self._queued = 0
        self._inline: dict[str, int] = {}
        self._bucket_floors: dict[int, int] = {}

    def _observe_live_transport(self) -> None:
        """Sample retained logical bytes, independently of worst-case reservations."""
        if current_collector() is None:
            return
        record_resource_observation("ipc_bytes", sum(self._inline.values()))
        if self.transport is not None:
            try:
                record_resource_observation("spill_bytes", self.transport.retained_bytes())
            except BaseException:
                collector = current_collector()
                if collector is not None:
                    try:
                        collector.incomplete("resource_sample_unobserved")
                    except BaseException:
                        pass

    def output_received(self, lease: ResourceLease, transfer: Any) -> None:
        if type(transfer) is Transfer:
            self._inline[lease.call.owner] = (
                self._inline.get(lease.call.owner, 0)
                + (len(transfer.inline) if type(transfer.inline) is bytes else 0)
            )
        self._observe_live_transport()

    def observe_estimate(self, lease: ResourceLease, rss: Any) -> None:
        estimate = lease.estimate
        if (
            estimate is not None and estimate.bucket is not None
            and type(rss) is dict and rss.keys() == {"samples", "sampled_peak_bytes"}
            and type(rss["samples"]) is int and 0 < rss["samples"] <= 2
            and type(rss["sampled_peak_bytes"]) is int
            and estimate.bytes < rss["sampled_peak_bytes"] <= (2**63 - 1) // 2
        ):
            # Preserve the completed result. Only later admissions use the
            # observed underestimate; no default multiplier policy is changed.
            corrected = (rss["sampled_peak_bytes"] * 5 + 3) // 4 + self.policy.fixed_worker_overhead_bytes
            self._bucket_floors[estimate.bucket] = max(self._bucket_floors.get(estimate.bucket, 0), corrected)
        collector = current_collector()
        if collector is not None:
            try:
                collector.estimation_observation(self.policy, lease, rss)
            except BaseException:
                try:
                    collector.incomplete("incomplete_instrumentation")
                except BaseException:
                    pass

    def prevent_admission(self) -> None:
        self._poisoned = True

    def reservation_snapshot(self) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
        """Return source-free policy/reservation facts, not RSS or actual disk usage."""
        return (
            {
                "job_bytes": self.policy.job_bytes,
                "controller_bytes": self.policy.controller_bytes,
                "worker_bytes": self.policy.worker_bytes,
                "input_multiplier": self.policy.input_multiplier,
                "queue_bytes": self.policy.queue_bytes,
                "spill_bytes": self.policy.spill_bytes,
                "worker_slots": self.workers,
            },
            {
                "active_leases": self.peak_active,
                "body_bytes": self.peak_body,
                "estimated_memory_bytes": self.peak_memory,
                "spill_reserved_bytes": self.peak_spill,
            },
            {
                "retained_leases": self.active,
                "retained_body_bytes": self.body,
                "retained_estimated_memory_bytes": self.memory,
                "retained_spill_reserved_bytes": self.spill,
                "admission_blocked_runs": int(self._poisoned),
            },
        )

    async def acquire(self, payload: Any) -> ResourceLease:
        self._queued += 1
        record_resource_observation("queue_depth", self._queued)
        queued = [True]
        try:
            return await self._acquire(payload, queued)
        finally:
            if queued[0]:
                self._queued -= 1

    async def _acquire(self, payload: Any, queued: list[bool]) -> ResourceLease:
        async with observed_lock(self._prepare, "queue", component="admission_prepare_wait"):
            if self._poisoned:
                raise WorkerResourceError("asset_transport_unavailable")
            record_counter_observation(
                "isolated_slots.admission", checks=1, rejections=int(self.workers == 0),
            )
            if self.workers == 0:
                raise WorkerResourceError("asset_memory_admission_limit")
            # Count without a serialized copy. Keep one sized candidate waiting;
            # do not allocate one max-size pickle for every blocked worker slot.
            with observed_span("submit", component="admission_payload_size"):
                body = await settled_io(bounded_size, payload, self.transport_policy.payload_bytes)
            source_bytes = payload.source_bytes if type(payload) is ReferencedPayload else 0
            if type(source_bytes) is not int or source_bytes < 0:
                raise WorkerResourceError("asset_memory_admission_limit")
            estimate = self.policy.estimate(
                body + source_bytes,
                ast_nodes=payload.ast_nodes if type(payload) is ReferencedPayload else None,
                virtual_sources=payload.virtual_sources if type(payload) is ReferencedPayload else None,
            )
            if estimate.bucket is not None and self._bucket_floors.get(estimate.bucket, 0) > estimate.bytes:
                estimate = MemoryEstimate(self._bucket_floors[estimate.bucket], estimate.basis, estimate.bucket)
            memory = estimate.bytes
            available = (
                self.policy.job_bytes
                - self.policy.controller_bytes
                - self.workers * self.policy.worker_bytes
            )
            solo = type(payload) is ReferencedPayload and payload.solo is True and available > 0
            if solo and memory > available:
                # It reserves the whole budget, so it starts only when nothing else runs and
                # nothing else starts beside it.
                memory = available
            record_counter_observation(
                "isolated_slots.admission", checks=1, rejections=int(memory > available),
            )
            if memory > available:
                raise WorkerResourceError("asset_memory_admission_limit")
            spill = (
                self.transport_policy.disk_bytes(body)
                + self.transport_policy.disk_bytes(self.transport_policy.payload_bytes)
                + self.transport_policy.write_reserve
            )
            record_counter_observation(
                "isolated_slots.admission", checks=1, rejections=int(spill > self.policy.spill_bytes),
            )
            if spill > self.policy.spill_bytes:
                raise WorkerResourceError("asset_spill_limit")
            async with self._changed:
                while True:
                    if self._poisoned:
                        raise WorkerResourceError("asset_transport_unavailable")
                    if estimate.bucket is not None and self._bucket_floors.get(estimate.bucket, 0) > memory:
                        estimate = MemoryEstimate(self._bucket_floors[estimate.bucket], estimate.basis, estimate.bucket)
                        memory = min(estimate.bytes, available) if solo else estimate.bytes
                        record_counter_observation(
                            "isolated_slots.admission", checks=1, rejections=int(memory > available),
                        )
                        if memory > available:
                            raise WorkerResourceError("asset_memory_admission_limit")
                    # A permitted input above the normal body budget runs alone.
                    body_fits = self.body + body <= self.policy.queue_bytes or self.active == 0
                    if (
                        body_fits
                        and self.memory + memory <= available
                        and self.spill + spill <= self.policy.spill_bytes
                    ):
                        break
                    with observed_span("queue", component="admission_budget_wait"):
                        await self._changed.wait()
                self.active += 1
                self.body += body
                self.memory += memory
                self.spill += spill
                self.peak_active = max(self.peak_active, self.active)
                self.peak_body = max(self.peak_body, self.body)
                self.peak_memory = max(self.peak_memory, self.memory)
                self.peak_spill = max(self.peak_spill, self.spill)
                self._queued -= 1
                queued[0] = False
            owner = uuid.uuid4().hex
            try:
                with observed_span("ipc", component="admission_payload_encode"):
                    raw = await settled_io(
                        bounded_dumps, payload, self.transport_policy.payload_bytes
                    )
                if len(raw) != body:
                    # A mutable/custom reducer changed between sizing and write.
                    # Never silently exceed the already acquired reservation.
                    raise WorkerResourceError("asset_transport_serialization_failed")
                if self.transport is None:
                    # Creation is synchronous and small: cancellation cannot lose
                    # the fresh directory before it has an owner for cleanup.
                    self.transport = Transport.create(self.parent, self.transport_policy)
                observe_transport = current_collector() is not None
                with capture_transport_writes(owner, "input", enabled=observe_transport) as capture:
                    try:
                        with observed_span("ipc", component="admission_payload_pack"):
                            transfer = await settled_io(self.transport.pack, raw, owner, "input")
                    finally:
                        if observe_transport:
                            record_transport_write_observation(
                                "input", capture.snapshot() if capture is not None else None,
                            )
                record_transport_observation(transfer)
                self._inline[owner] = len(transfer.inline) if type(transfer.inline) is bytes else 0
                self._observe_live_transport()
                return ResourceLease(
                    ResourceCall(
                        self.transport, owner, transfer, observe_transport,
                        bool(self.policy.buckets) or observe_transport,
                    ),
                    body, memory, spill, estimate,
                    payload.ast_nodes if type(payload) is ReferencedPayload else None,
                    payload.virtual_sources if type(payload) is ReferencedPayload else None,
                )
            except BaseException:
                try:
                    if self.transport is not None:
                        self._observe_live_transport()
                        await settled_io(self.transport.cleanup, owner)
                except BaseException:
                    await self._retain_failed_cleanup()
                    raise
                await self._release_counts(body, memory, spill)
                raise

    async def _retain_failed_cleanup(self) -> None:
        async with self._changed:
            self._poisoned = True
            # Wake blocked candidates to reject them without falsely releasing
            # the reservation still owned by the failed cleanup.
            self._changed.notify_all()

    async def _release_counts(self, body: int, memory: int, spill: int) -> None:
        async with self._changed:
            self.active -= 1
            self.body -= body
            self.memory -= memory
            self.spill -= spill
            self._changed.notify_all()

    async def release(self, lease: ResourceLease) -> None:
        self._observe_live_transport()
        try:
            await settled_io(lease.call.transport.cleanup, lease.call.owner)
        except BaseException:
            await self._retain_failed_cleanup()
            raise
        await self._release_counts(lease.body, lease.memory, lease.spill)
        self._inline.pop(lease.call.owner, None)

    async def close(self) -> None:
        if self.transport is not None:
            try:
                await settled_io(self.transport.cleanup)
            except BaseException:
                await self._retain_failed_cleanup()
                raise
            # The caller has settled all worker slots. Successful whole-run
            # removal also discharges reservations retained by earlier errors.
            async with self._changed:
                self.active = self.body = self.memory = self.spill = 0
                self._inline.clear()
                self._changed.notify_all()
