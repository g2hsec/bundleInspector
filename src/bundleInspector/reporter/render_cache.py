"""Bounded command-local reuse of fully encoded native renderer output.

This cache contains text, never a report or a sanitization capability. A caller
supplies the current preparation key; source fingerprints additionally guard
the first render, when preparation may create that key during iteration.
"""

from __future__ import annotations

import math
import struct
import sys
import threading
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from types import BuiltinFunctionType, FunctionType

from bundleInspector.reporter.prepared_snapshot import _fingerprint
from bundleInspector.storage.models import Report

_MAX_RESIDENT_BYTES = 8 * 1024 * 1024
_MAX_FRAGMENTS = 4096
_MAX_ENTRIES = 4
_CHUNK_CHARS = 4096
_PENDING_PIECES = 64
_POINTER_BYTES = struct.calcsize("P")


def _text_charge(text: str) -> int:
    return sys.getsizeof(text) + _POINTER_BYTES


def _supported_key(key: object, depth: int = 0) -> bool:
    """Avoid invoking arbitrary hashing/equality hooks in optimization keys."""
    kind = type(key)
    if depth > 16:
        return False
    if key is None or kind in (str, bytes, int, bool, FunctionType, BuiltinFunctionType):
        return True
    if type(key) is float:
        return math.isfinite(key)
    return type(key) is tuple and len(key) <= 64 and all(
        _supported_key(item, depth + 1) for item in key
    )


def _current_key(key: Callable[[], tuple[object, ...] | None]) -> tuple[object, ...] | None:
    value = key()
    if type(value) is not tuple or not _supported_key(value):
        return None

    def inert(item: object) -> object:
        if type(item) in (FunctionType, BuiltinFunctionType):
            # A custom callback can close over a Report. Its identity may
            # participate in a key without keeping that closure alive.
            return ("native-function", weakref.ref(item))
        if type(item) is tuple:
            return tuple(inert(part) for part in item)
        return item

    try:
        return tuple(inert(part) for part in value)
    except TypeError:
        return None


@dataclass(frozen=True)
class _Entry:
    owner: weakref.ReferenceType[Report]
    chunks: tuple[str, ...]
    charge: int


class _Registry:
    def __init__(self) -> None:
        self.entries: OrderedDict[tuple[int, tuple[object, ...]], _Entry] = OrderedDict()
        self.collectors: dict[int, _Collector] = {}
        self.resident_bytes = 0
        self.fragments = 0
        self.closed = False
        self.lock = threading.RLock()

    def _discard(self, identity: tuple[int, tuple[object, ...]]) -> None:
        entry = self.entries.pop(identity)
        self.resident_bytes -= entry.charge
        self.fragments -= len(entry.chunks)

    def lookup(self, report: Report, key: tuple[object, ...]) -> tuple[str, ...] | None:
        with self.lock:
            if self.closed:
                return None
            identity = (id(report), key)
            entry = self.entries.get(identity)
            if entry is None or entry.owner() is not report:
                return None
            self.entries.move_to_end(identity)
            return entry.chunks

    def reserve(self, collector: _Collector, text: str) -> bool:
        return self.adjust(collector, _text_charge(text), 1)

    def adjust(self, collector: _Collector, charge: int, fragments: int) -> bool:
        with self.lock:
            if self.closed or not collector.active:
                return False
            while self.entries and (
                self.resident_bytes + charge > _MAX_RESIDENT_BYTES
                or self.fragments + fragments > _MAX_FRAGMENTS
            ):
                self._discard(next(iter(self.entries)))
            if (
                self.resident_bytes + charge > _MAX_RESIDENT_BYTES
                or self.fragments + fragments > _MAX_FRAGMENTS
            ):
                return False
            self.resident_bytes += charge
            self.fragments += fragments
            collector.charge += charge
            collector.fragments += fragments
            return True

    def publish(self, collector: _Collector, report: Report, key: tuple[object, ...]) -> None:
        with self.lock:
            if self.closed or not collector.active:
                return
            identity = (id(report), key)
            if identity in self.entries:
                self._discard(identity)
            while self.entries and len(self.entries) >= _MAX_ENTRIES:
                self._discard(next(iter(self.entries)))
            if _MAX_ENTRIES < 1:
                return

            def expired(reference: weakref.ReferenceType[Report]) -> None:
                with self.lock:
                    entry = self.entries.get(identity)
                    if entry is not None and entry.owner is reference:
                        self._discard(identity)

            self.entries[identity] = _Entry(
                weakref.ref(report, expired), tuple(collector.chunks), collector.charge,
            )
            self.collectors.pop(id(collector), None)
            collector.active = False
            collector.chunks.clear()
            collector.charge = collector.fragments = 0

    def close(self) -> None:
        with self.lock:
            self.closed = True
            for collector in tuple(self.collectors.values()):
                collector.discard()
            self.entries.clear()
            self.resident_bytes = self.fragments = 0


class _Collector:
    def __init__(self, registry: _Registry) -> None:
        self.registry = registry
        self.chunks: list[str] = []
        self.pending: list[str] = []
        self.pending_chars = 0
        self.charge = self.fragments = 0
        with registry.lock:
            self.active = not registry.closed
            if self.active:
                registry.collectors[id(self)] = self

    def discard(self) -> None:
        with self.registry.lock:
            if self.active:
                self.registry.resident_bytes -= self.charge
                self.registry.fragments -= self.fragments
            self.registry.collectors.pop(id(self), None)
            self.active = False
            self.chunks.clear()
            self.pending.clear()
            self.pending_chars = self.charge = self.fragments = 0

    def _merge_pending(self, *, complete: bool) -> None:
        if not self.pending:
            return
        # The only temporary joined allocation is at most _CHUNK_CHARS code
        # points. Mixed-width Unicode can widen earlier ASCII code points, so
        # charge the merged representation before retaining it.
        merged = "".join(self.pending)
        old_charge = sum(_text_charge(piece) for piece in self.pending)
        change = _text_charge(merged) - old_charge
        fragment_change = 1 - len(self.pending)
        if not self.registry.adjust(self, change, fragment_change):
            self.discard()
            return
        self.pending.clear()
        if complete:
            self.chunks.append(merged)
            self.pending_chars = 0
        else:
            self.pending.append(merged)

    def append(self, part: str) -> None:
        with self.registry.lock:
            if not self.active:
                return
            if type(part) is not str:
                self.discard()
                return
            offset = 0
            while offset < len(part):
                end = min(len(part), offset + _CHUNK_CHARS - self.pending_chars)
                piece = part[offset:end]
                if not self.registry.reserve(self, piece):
                    self.discard()
                    return
                self.pending.append(piece)
                self.pending_chars += len(piece)
                offset = end
                if self.pending_chars == _CHUNK_CHARS:
                    self._merge_pending(complete=True)
                elif len(self.pending) >= _PENDING_PIECES:
                    self._merge_pending(complete=False)
                if not self.active:
                    return

    def finish(self) -> None:
        with self.registry.lock:
            if self.active:
                self._merge_pending(complete=True)


_CACHE: ContextVar[_Registry | None] = ContextVar("renderer_projection_session", default=None)


@contextmanager
def renderer_projection_session() -> Iterator[None]:
    """Isolate nested commands and close caches inherited by copied contexts."""
    registry = _Registry()
    token = _CACHE.set(registry)
    try:
        yield
    finally:
        registry.close()
        _CACHE.reset(token)


def reuse_renderer_output(
    report: Report,
    key: Callable[[], tuple[object, ...] | None],
    render: Callable[[], Iterator[str]],
) -> Iterator[str]:
    """Stream normally, retaining only a bounded, fully completed projection.

    Keys must validate the current generation and policy on every call. When
    preparation creates the first key during rendering, matching inert source
    fingerprints also prevent binding older output to a changed report.
    """
    registry = _CACHE.get()
    if registry is None or registry.closed or type(report) is not Report:
        yield from render()
        return
    initial_key = _current_key(key)
    if initial_key is not None:
        cached = registry.lookup(report, initial_key)
        if cached is not None:
            yield from cached
            return
    source_digest = _fingerprint(report)
    if source_digest is None:
        yield from render()
        return
    collector = _Collector(registry)
    try:
        yield from _collect_output(render(), collector)
        if not collector.active or _fingerprint(report) != source_digest:
            return
        final_key = _current_key(key)
        if final_key is None or (initial_key is not None and initial_key != final_key):
            return
        collector.finish()
        registry.publish(collector, report, final_key)
    finally:
        collector.discard()


def _collect_output(parts: Iterator[str], collector: _Collector) -> Iterator[str]:
    try:
        for part in parts:
            collector.append(part)
            yield part
    finally:
        close = getattr(parts, "close", None)
        if close is not None:
            close()
