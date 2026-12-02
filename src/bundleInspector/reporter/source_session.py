"""Command-local source evidence access, independent of sanitization authority."""

from __future__ import annotations

import threading
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from bundleInspector.storage.models import Report
from bundleInspector.storage.report_source_reader import ReportSourceReader
from bundleInspector.storage.source_reference import SourceUnavailable

_MAX_REPORT_SOURCES = 16


class _SourceRegistry:
    def __init__(self) -> None:
        self.entries: dict[int, tuple[weakref.ReferenceType[Report], ReportSourceReader]] = {}
        self.readers: dict[int, tuple[ReportSourceReader, int]] = {}
        self.closed = False
        self.lock = threading.RLock()

    def _remove(self, identity: int, reference: weakref.ReferenceType[Report]) -> None:
        with self.lock:
            entry = self.entries.get(identity)
            if entry is None or entry[0] is not reference:
                return
            del self.entries[identity]
            reader, count = self.readers[id(entry[1])]
            if count == 1:
                del self.readers[id(reader)]
                reader.clear_cache()
            else:
                self.readers[id(reader)] = (reader, count - 1)

    def register(self, report: Report, reader: ReportSourceReader) -> bool:
        with self.lock:
            if self.closed or not reader.matches_report(report):
                return False
            identity = id(report)
            previous = self.entries.get(identity)
            if previous is not None and previous[0]() is report and previous[1] is reader:
                return True
            if previous is None and len(self.entries) >= _MAX_REPORT_SOURCES:
                return False
            if previous is not None:
                self._remove(identity, previous[0])
            reference = weakref.ref(report, lambda ref: self._remove(identity, ref))
            self.entries[identity] = (reference, reader)
            count = self.readers.get(id(reader), (reader, 0))[1]
            self.readers[id(reader)] = (reader, count + 1)
            return True

    def lookup(self, report: Report, *, checked: bool = False) -> ReportSourceReader | None:
        with self.lock:
            if self.closed:
                return None
            entry = self.entries.get(id(report))
            if entry is None or entry[0]() is not report:
                return None
            if not entry[1].matches_report(report):
                if checked:
                    raise SourceUnavailable()
                return None
            return entry[1]

    def close(self) -> None:
        with self.lock:
            self.closed = True
            readers = tuple(reader for reader, _count in self.readers.values())
            self.entries.clear()
            self.readers.clear()
            for reader in readers:
                reader.clear_cache()


_SOURCES: ContextVar[_SourceRegistry | None] = ContextVar("report_source_session", default=None)


@contextmanager
def report_source_session() -> Iterator[None]:
    """Scope source readers to a command; nested commands isolate and restore.

    May decorate synchronous CLI commands. Async callers use ``with`` around
    their awaits so the scope includes their tasks and copied thread contexts.
    """
    from bundleInspector.reporter.prepared_snapshot import command_preparation_session
    from bundleInspector.reporter.render_cache import renderer_projection_session

    registry = _SourceRegistry()
    token = _SOURCES.set(registry)
    try:
        with command_preparation_session(), renderer_projection_session():
            yield
    finally:
        registry.close()
        _SOURCES.reset(token)


def register_report_sources(report: Report, reader: ReportSourceReader) -> bool:
    registry = _SOURCES.get()
    if registry is None or type(report) is not Report or type(reader) is not ReportSourceReader:
        return False
    return registry.register(report, reader)


def report_source_reader(report: Report) -> ReportSourceReader | None:
    registry = _SOURCES.get()
    if registry is None or type(report) is not Report:
        return None
    return registry.lookup(report)


def share_report_sources(source: Report, projected: Report) -> bool:
    """Share evidence only after independently checking projected asset binding."""
    if type(source) is not Report or type(projected) is not Report:
        return False
    reader = report_source_reader(source)
    return reader is not None and register_report_sources(projected, reader)


@contextmanager
def checked_report_sources(report: Report) -> Iterator[ReportSourceReader | None]:
    """Fail rendering if a registered source becomes unavailable during preparation.

    Sanitizers may conservatively catch SourceUnavailable. The counter preserves
    that storage behavior while preventing a complete-looking output after loss.
    """
    registry = _SOURCES.get()
    reader = (
        registry.lookup(report, checked=True)
        if registry is not None and type(report) is Report else None
    )
    failures = reader.read_failure_count if reader is not None else 0
    yield reader
    if reader is not None and reader.read_failure_count != failures:
        raise SourceUnavailable()
