"""Private reuse of unchanged, completed report sanitization.

Only the full report sanitizer can complete a capture. Storage publishes that
capture after its commit succeeds; command preparations publish after checked
source access succeeds. Reporters receive isolated copies. No model field,
external flag, Finding proof or stored authority is a report capability.
"""

from __future__ import annotations

import hashlib
import math
import secrets
import struct
import threading
import weakref
from collections import OrderedDict
from collections.abc import Callable, Generator, Iterable, Iterator
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, cast, overload

from pydantic import BaseModel

from bundleInspector.storage import models
from bundleInspector.storage.models import Category, Finding, Report

if TYPE_CHECKING:
    from bundleInspector.storage.report_source_reader import ReportSourceReader

_REVISION = "prepared-report-v1"
_CHUNK_CHARS = 16_384
_MAX_FIELDS = 2_097_152
_MAX_GENERATIONS = 4
_PROOF_FIELD = "__bundleinspector_redaction_proof"
_CORE_MODELS = {
    cls: tuple(cls.model_fields)
    for cls in vars(models).values()
    if isinstance(cls, type) and issubclass(cls, BaseModel) and cls.__module__ == models.__name__
}
_CORE_ENUMS = frozenset(
    cls for cls in vars(models).values()
    if isinstance(cls, type) and issubclass(cls, Enum) and cls.__module__ == models.__name__
)
_ISSUER = object()
_LOCK = threading.RLock()


class _UnsupportedGraph(ValueError):
    pass


def _fingerprint(report: Report, *, discard_invalid_proofs: bool = False) -> bytes | None:
    """Hash declared inert values without dumping raw bodies or invoking hooks.

    This is a mutation check, not a sanitization or authority check. Unknown
    values, subclasses, cycles and excessive graphs bypass the optimization.
    """
    if type(report) is not Report:
        return None
    digest = hashlib.sha256()
    active: set[int] = set()
    remaining = _MAX_FIELDS

    def blob(tag: bytes, value: bytes) -> None:
        digest.update(tag)
        digest.update(str(len(value)).encode("ascii") + b":")
        view = memoryview(value)
        for offset in range(0, len(value), 65_536):
            digest.update(view[offset:offset + 65_536])

    def visit(value: Any, depth: int = 0) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 32:
            raise _UnsupportedGraph()
        kind = type(value)
        if value is None:
            digest.update(b"n;")
        elif kind is bool:
            digest.update(b"t;" if value else b"f;")
        elif kind is str:
            digest.update(b"s" + str(len(value)).encode("ascii") + b":")
            for offset in range(0, len(value), _CHUNK_CHARS):
                digest.update(value[offset:offset + _CHUNK_CHARS].encode("utf-8", "surrogatepass"))
        elif kind is bytes:
            blob(b"b", value)
        elif kind is int:
            if value.bit_length() > 13_000:
                raise _UnsupportedGraph()
            blob(b"i", str(value).encode("ascii"))
        elif kind is float:
            if not math.isfinite(value):
                raise _UnsupportedGraph()
            blob(b"f", struct.pack("!d", value))
        elif kind is datetime:
            if value.tzinfo is not None and type(value.tzinfo) is not timezone:
                raise _UnsupportedGraph()
            blob(b"d", datetime.isoformat(value).encode("ascii"))
            visit(value.fold, depth + 1)
        elif kind in _CORE_ENUMS:
            blob(b"e", kind.__name__.encode("ascii"))
            visit(object.__getattribute__(value, "_value_"), depth + 1)
        elif kind in (dict, list, tuple) or kind in _CORE_MODELS:
            identity = id(value)
            if identity in active:
                raise _UnsupportedGraph()
            active.add(identity)
            try:
                if kind is dict:
                    digest.update(b"{" + str(dict.__len__(value)).encode("ascii") + b":")
                    for key, item in dict.items(value):
                        visit(key, depth + 1)
                        visit(item, depth + 1)
                elif kind in (list, tuple):
                    digest.update((b"[" if kind is list else b"(") + str(len(value)).encode("ascii") + b":")
                    iterator = list.__iter__(value) if kind is list else tuple.__iter__(value)
                    for item in iterator:
                        visit(item, depth + 1)
                else:
                    values = object.__getattribute__(value, "__dict__")
                    fields = _CORE_MODELS[kind]
                    if type(values) is not dict or any(
                        key not in fields and not (kind is Finding and key == _PROOF_FIELD)
                        for key in dict.keys(values)
                    ):
                        raise _UnsupportedGraph()
                    blob(b"m", kind.__name__.encode("ascii"))
                    for name in fields:
                        if name not in values:
                            raise _UnsupportedGraph()
                        visit(dict.__getitem__(values, name), depth + 1)
                    if kind is Finding:
                        proof = dict.get(values, _PROOF_FIELD)
                        if discard_invalid_proofs and proof is not None:
                            from bundleInspector.reporter.redaction import (
                                _has_finding_redaction_proof,
                            )

                            if not _has_finding_redaction_proof(value):
                                proof = None
                        visit(proof, depth + 1)
                digest.update(b";")
            finally:
                active.remove(identity)
        else:
            raise _UnsupportedGraph()

    try:
        visit(report)
    except (ValueError, TypeError, RuntimeError, OverflowError, RecursionError):
        return None
    return digest.digest()


class _FindingRowsSource(Protocol):
    @property
    def findings(self) -> Iterable[Finding]: ...


def secret_group_refs(report: _FindingRowsSource) -> dict[int, str]:
    """Group available original values while keeping legacy mask-only rows distinct."""
    from bundleInspector.reporter.redaction import is_canonical_redaction_mask
    raw_groups: dict[tuple[str, bytes], str] = {}
    refs: dict[int, str] = {}
    next_ordinal = 1
    for index, finding in enumerate(report.findings):
        if finding.category != Category.SECRET:
            continue
        raw = finding.extracted_value
        family = finding.value_type or finding.rule_id
        available = (
            type(raw) is str and raw != ""
            and not is_canonical_redaction_mask(raw)
        )
        if available:
            key = (family, raw.encode("utf-8", errors="surrogatepass"))
            group_id = raw_groups.get(key)
            if group_id is None:
                group_id = f"sv-{next_ordinal:06d}"
                next_ordinal += 1
                raw_groups[key] = group_id
        else:
            group_id = f"sv-{next_ordinal:06d}"
            next_ordinal += 1
        refs[index] = group_id
    return refs


def _redaction_revision() -> tuple[object, ...]:
    from bundleInspector.reporter import redaction

    return (_REVISION, redaction._REDACTION_PROFILE_VERSION, redaction.sanitize_report_copy)


def _matching_mask_policy(report: _FindingRowsSource) -> bool:
    """Legacy mask options no longer affect report content or cache eligibility."""
    return True


@dataclass(frozen=True, slots=True)
class _PreparedGeneration:
    issuer: object = field(repr=False)
    generation: str
    source_digest: bytes = field(repr=False)
    sanitized: Report = field(repr=False)
    secret_groups: tuple[tuple[int, str], ...] = field(repr=False)
    redaction_revision: tuple[object, ...] = field(repr=False)


@dataclass
class _Capture:
    source: Report | None = field(repr=False)
    prepared: _PreparedGeneration | None = field(default=None, repr=False)


_CAPTURE: ContextVar[_Capture | None] = ContextVar("prepared_report_capture", default=None)
_GENERATIONS: OrderedDict[int, tuple[weakref.ReferenceType[Report], _PreparedGeneration]] = OrderedDict()


@contextmanager
def capture_storage_sanitization(source: Report) -> Iterator[_Capture]:
    """Observe the existing sanitizer without accepting a claimed safe report."""
    capture = _Capture(source)
    token = _CAPTURE.set(capture)
    try:
        yield capture
    finally:
        capture.source = None
        _CAPTURE.reset(token)


def _complete_sanitization(
    source: Report,
    sanitized: Report,
    *,
    visible_chars: int,
    public: bool,
    include_raw_assets: bool,
    honor_existing_mask: bool,
    recordwise_redaction: bool = False,
    source_reader: ReportSourceReader | None = None,
) -> None:
    """Called only after the full report sanitizer has produced its result."""
    _complete_renderer_sanitization(
        source, sanitized, visible_chars=visible_chars, public=public,
        include_raw_assets=include_raw_assets, honor_existing_mask=honor_existing_mask,
        recordwise_redaction=recordwise_redaction, source_reader=source_reader,
    )
    capture = _CAPTURE.get()
    if (
        capture is None or capture.source is not source or capture.prepared is not None
        or visible_chars != 4 or public or include_raw_assets or not honor_existing_mask
        or type(source) is not Report or type(sanitized) is not Report
    ):
        return
    source_digest = _fingerprint(source)
    if source_digest is None or not _matching_mask_policy(source):
        return
    capture.prepared = _PreparedGeneration(
        _ISSUER, secrets.token_hex(16), source_digest, sanitized,
        tuple(secret_group_refs(source).items()), _redaction_revision(),
    )


def publish_storage_preparation(report: Report, capture: _Capture | None) -> None:
    """Associate a completed native commit with its original, still mutable input."""
    prepared = capture.prepared if type(capture) is _Capture else None
    if (
        type(report) is not Report or type(prepared) is not _PreparedGeneration
        or prepared.issuer is not _ISSUER
    ):
        return
    source_digest = _fingerprint(report)
    if source_digest is None:
        return
    if source_digest != prepared.source_digest:
        # Inert storage snapshots discard stale finding proofs. A projected
        # local finding may still carry those inert bytes in its caller graph.
        # Admit only this exact snapshot transformation, then bind reuse to the
        # full original graph so any later proof edit still invalidates it.
        if _fingerprint(report, discard_invalid_proofs=True) != prepared.source_digest:
            return
        prepared = replace(prepared, source_digest=source_digest)
    identity = id(report)

    def expired(reference: weakref.ReferenceType[Report]) -> None:
        with _LOCK:
            current = _GENERATIONS.get(identity)
            if current is not None and current[0] is reference:
                _GENERATIONS.pop(identity, None)

    reference = weakref.ref(report, expired)
    with _LOCK:
        _GENERATIONS[identity] = (reference, prepared)
        _GENERATIONS.move_to_end(identity)
        while len(_GENERATIONS) > _MAX_GENERATIONS:
            _GENERATIONS.popitem(last=False)


@dataclass(frozen=True)
class PreparedReportCopy:
    """A private renderer copy and projection key, never a reusable capability."""
    report: Report = field(repr=False)
    secret_groups: dict[int, str] = field(repr=False)
    projection_key: tuple[object, ...] | None


def _prepared_generation(
    report: Report,
    *,
    renderer: str,
    visible_chars: int,
    include_raw_assets: bool = False,
) -> _PreparedGeneration | None:
    if (
        type(report) is not Report or type(visible_chars) is not int or visible_chars != 4
        or include_raw_assets or renderer not in {"json", "sarif", "html"}
    ):
        return None
    identity = id(report)
    with _LOCK:
        entry = _GENERATIONS.get(identity)
    if entry is None or entry[0]() is not report:
        return None
    prepared = entry[1]
    if (
        prepared.issuer is not _ISSUER or prepared.redaction_revision != _redaction_revision()
        or _fingerprint(report) != prepared.source_digest
    ):
        with _LOCK:
            if _GENERATIONS.get(identity) is entry:
                _GENERATIONS.pop(identity, None)
        return None
    return prepared


def has_prepared_generation(
    report: Report,
    *,
    renderer: str = "json",
    visible_chars: int = 4,
    include_raw_assets: bool = False,
) -> bool:
    """Check native generation reuse without allocating a renderer copy.

    This is a current-state observation, not a reservation: later mutation,
    policy changes or bounded-registry eviction still require normal fallback.
    """
    from bundleInspector.reporter.spooled_preparation import has_storage_spool

    if (
        not include_raw_assets and renderer in {"json", "sarif", "html"}
        and has_storage_spool(report, visible_chars=visible_chars)
    ):
        return True
    return _prepared_generation(
        report, renderer=renderer, visible_chars=visible_chars,
        include_raw_assets=include_raw_assets,
    ) is not None


def prepared_report_copy(
    report: Report,
    *,
    renderer: str,
    visible_chars: int,
    include_raw_assets: bool = False,
    locale: str = "",
    projection_options: tuple[object, ...] = (),
) -> PreparedReportCopy | None:
    """Reuse only the fixed equivalent mask-on, raw-off native policy.

    Projection work remains renderer-owned. Locale/options participate in its
    generation key; a view model or output from another policy is never reused.
    """
    from bundleInspector.reporter.spooled_preparation import lease_storage_spool

    if not include_raw_assets and renderer in {"json", "sarif", "html"}:
        with lease_storage_spool(report, visible_chars=visible_chars) as generation:
            if generation is not None:
                from bundleInspector.reporter.record_source import _FinalizedRecordSource

                source = _FinalizedRecordSource(generation.report)
                copied = source.header()
                for kind in ("assets", "findings", "correlations", "clusters"):
                    with closing(source.records(kind)) as records:
                        setattr(copied, kind, list(records))
                source.validate()
                return PreparedReportCopy(
                    copied, dict(generation.secret_groups),
                    (generation.generation, generation.revision, renderer, locale, projection_options),
                )
    prepared = _prepared_generation(
        report, renderer=renderer, visible_chars=visible_chars,
        include_raw_assets=include_raw_assets,
    )
    if prepared is None:
        return None
    # The registry never exposes its sanitized graph. Reporters normalize,
    # project completeness and compute summary only on their independent copy.
    copied = prepared.sanitized.model_copy(deep=True)
    copied.source_redaction_authority = None
    return PreparedReportCopy(
        copied, dict(prepared.secret_groups),
        (prepared.generation, prepared.redaction_revision, renderer, locale, projection_options),
    )


@dataclass(frozen=True, slots=True)
class _RendererGeneration:
    generation: str
    source_digest: bytes = field(repr=False)
    sanitized: Report = field(repr=False)
    secret_groups: tuple[tuple[int, str], ...] = field(repr=False)
    revision: tuple[object, ...] = field(repr=False)
    visible_chars: int
    recordwise_redaction: bool
    reader: ReportSourceReader | None = field(repr=False)
    read_failure_count: int


@dataclass
class _RendererCapture:
    source: Report | None = field(repr=False)
    source_digest: bytes = field(repr=False)
    secret_groups: tuple[tuple[int, str], ...] = field(repr=False)
    revision: tuple[object, ...] = field(repr=False)
    sanitizer: Callable[..., Report] = field(repr=False)
    visible_chars: int
    recordwise_redaction: bool
    reader: ReportSourceReader | None = field(repr=False)
    read_failure_count: int
    sanitized: Report | None = field(default=None, repr=False)


class _RendererRegistry:
    """Count-bounded, command-owned sanitized graphs; sources stay reader-owned."""

    def __init__(self) -> None:
        self.entries: OrderedDict[
            tuple[int, int, bool], tuple[weakref.ReferenceType[Report], _RendererGeneration]
        ] = OrderedDict()
        self.closed = False
        self.lock = threading.RLock()

    def close(self) -> None:
        with self.lock:
            self.closed = True
            self.entries.clear()

    def discard(
        self, key: tuple[int, int, bool],
        entry: tuple[weakref.ReferenceType[Report], _RendererGeneration],
    ) -> None:
        with self.lock:
            if self.entries.get(key) is entry:
                self.entries.pop(key, None)

    def publish(self, report: Report, generation: _RendererGeneration) -> bool:
        key = (id(report), generation.visible_chars, generation.recordwise_redaction)

        def expired(reference: weakref.ReferenceType[Report]) -> None:
            with self.lock:
                entry = self.entries.get(key)
                if entry is not None and entry[0] is reference:
                    self.entries.pop(key, None)

        reference = weakref.ref(report, expired)
        with self.lock:
            if self.closed:
                return False
            self.entries[key] = (reference, generation)
            self.entries.move_to_end(key)
            while len(self.entries) > _MAX_GENERATIONS:
                self.entries.popitem(last=False)
            return True


_RENDERERS: ContextVar[_RendererRegistry | None] = ContextVar(
    "renderer_preparation_session", default=None,
)
_RENDER_CAPTURE: ContextVar[_RendererCapture | None] = ContextVar(
    "renderer_preparation_capture", default=None,
)


@contextmanager
def command_preparation_session() -> Iterator[None]:
    """Give one command independent preparation ownership, including copied contexts."""
    from bundleInspector.reporter.spooled_preparation import storage_spool_session

    registry = _RendererRegistry()
    token = _RENDERERS.set(registry)
    try:
        with storage_spool_session():
            yield
    finally:
        registry.close()
        _RENDERERS.reset(token)


def _native_renderer_policy(
    sanitizer: object, visible_chars: object, recordwise_redaction: object, renderer: object,
) -> bool:
    from bundleInspector.reporter import redaction

    return (
        sanitizer is redaction._NATIVE_REPORT_SANITIZER
        and redaction.sanitize_report_copy is sanitizer
        and type(visible_chars) is int
        and 0 <= visible_chars <= redaction._MAX_CANONICAL_VISIBLE_CHARS
        and type(recordwise_redaction) is bool
        and type(renderer) is str and renderer in {"json", "sarif", "html"}
    )


def _complete_renderer_sanitization(
    source: Report,
    sanitized: Report,
    *,
    visible_chars: int,
    public: bool,
    include_raw_assets: bool,
    honor_existing_mask: bool,
    recordwise_redaction: bool,
    source_reader: ReportSourceReader | None,
) -> None:
    capture = _RENDER_CAPTURE.get()
    if (
        capture is None or capture.source is not source or capture.sanitized is not None
        or type(source) is not Report or type(sanitized) is not Report
        or public is not False or include_raw_assets is not False or honor_existing_mask is not False
        or type(visible_chars) is not int or visible_chars != capture.visible_chars
        or type(recordwise_redaction) is not bool
        or recordwise_redaction is not capture.recordwise_redaction
        or source_reader is not capture.reader
        or not _native_renderer_policy(
            capture.sanitizer, visible_chars, recordwise_redaction, "json",
        )
        or capture.revision != _redaction_revision()
    ):
        return
    capture.sanitized = sanitized


def _command_generation(
    report: Report,
    *,
    visible_chars: int,
    recordwise_redaction: bool,
    reader: ReportSourceReader | None,
) -> _RendererGeneration | None:
    registry = _RENDERERS.get()
    if registry is None:
        return None
    key = (id(report), visible_chars, recordwise_redaction)
    with registry.lock:
        entry = registry.entries.get(key) if not registry.closed else None
    if entry is None or entry[0]() is not report:
        return None
    generation = entry[1]
    if (
        generation.reader is not reader
        or generation.read_failure_count != (reader.read_failure_count if reader is not None else 0)
        or generation.revision != _redaction_revision()
        or _fingerprint(report) != generation.source_digest
    ):
        registry.discard(key, entry)
        return None
    with registry.lock:
        if registry.closed or registry.entries.get(key) is not entry:
            return None
        registry.entries.move_to_end(key)
    return generation


def _renderer_projection_key(
    generation: _RendererGeneration, renderer: str, locale: str, projection_options: tuple[object, ...],
) -> tuple[object, ...]:
    return (
        generation.generation, generation.revision,
        generation.visible_chars, generation.recordwise_redaction,
        renderer, locale, projection_options,
    )


def _renderer_copy(
    generation: _RendererGeneration, renderer: str, locale: str, projection_options: tuple[object, ...],
) -> PreparedReportCopy:
    copied = generation.sanitized.model_copy(deep=True)
    copied.source_redaction_authority = None
    return PreparedReportCopy(
        copied, dict(generation.secret_groups),
        _renderer_projection_key(generation, renderer, locale, projection_options),
    )


def renderer_preparation_key(
    report: Report,
    *,
    sanitizer: Callable[..., Report],
    visible_chars: int,
    recordwise_redaction: bool,
    renderer: str,
    locale: str = "",
    projection_options: tuple[object, ...] = (),
) -> tuple[object, ...] | None:
    """Observe a current private generation without allocating a renderer copy."""
    if type(report) is not Report or not _native_renderer_policy(
        sanitizer, visible_chars, recordwise_redaction, renderer,
    ):
        return None
    from bundleInspector.reporter.spooled_preparation import lease_storage_spool

    with lease_storage_spool(report, visible_chars=visible_chars) as generation:
        if generation is not None:
            return (
                generation.generation, generation.revision, renderer, locale, projection_options,
            )
    stored = _prepared_generation(report, renderer=renderer, visible_chars=visible_chars)
    if stored is not None:
        return (stored.generation, stored.redaction_revision, renderer, locale, projection_options)
    from bundleInspector.reporter.source_session import checked_report_sources

    with checked_report_sources(report) as reader:
        command_generation = _command_generation(
            report, visible_chars=visible_chars,
            recordwise_redaction=recordwise_redaction, reader=reader,
        )
        return (
            _renderer_projection_key(command_generation, renderer, locale, projection_options)
            if command_generation is not None else None
        )


def prepare_renderer_report(
    report: Report,
    *,
    sanitizer: Callable[..., Report],
    visible_chars: int,
    recordwise_redaction: bool,
    renderer: str,
    locale: str = "",
    projection_options: tuple[object, ...] = (),
) -> PreparedReportCopy:
    """Reuse an exact raw-off native policy within the current command.

    Storage preparation keeps its existing stricter policy. A new command
    generation exists only after the native sanitizer completes and checked
    source access succeeds. Neither source registration nor an external copy
    grants sanitization authority.
    """
    return cast(PreparedReportCopy, _prepare_renderer_result(
        report, sanitizer=sanitizer, visible_chars=visible_chars,
        recordwise_redaction=recordwise_redaction, renderer=renderer,
        locale=locale, projection_options=projection_options,
    ))


def _prepare_native_json(
    report: Report,
    *,
    visible_chars: int,
    recordwise_redaction: bool,
    indent: int | str | None,
) -> Iterator[str] | None:
    """Dispatch a native JSON result without exposing a registry-owned Report.

    The only consumer is the fixed native projector. Public preparation still
    returns an isolated copy; no callback or claimed-safe Report grants access
    to a private generation. Refused admission retains the reporter fallback.
    """
    from bundleInspector.reporter import json_reporter, redaction

    sanitizer = redaction.sanitize_report_copy
    if (
        type(report) is not Report
        or not _native_renderer_policy(sanitizer, visible_chars, recordwise_redaction, "json")
        or not (
            indent is None or type(indent) is int
            or (type(indent) is str and len(indent) <= 64)
        )
        or not json_reporter._native_projection_available()
    ):
        return None
    from bundleInspector.reporter.spooled_preparation import has_storage_spool, lease_storage_spool

    if has_storage_spool(report, visible_chars=visible_chars):
        def stored_chunks() -> Generator[str, None, None]:
            with lease_storage_spool(report, visible_chars=visible_chars) as generation:
                if generation is not None:
                    from bundleInspector.reporter.package_output import iter_record_json
                    from bundleInspector.reporter.record_source import _FinalizedRecordSource

                    source = _FinalizedRecordSource(generation.report)
                    with closing(iter_record_json(source, indent=indent)) as chunks:
                        yield from chunks
                    source.validate()
                    return
            # Admission is checked again when iteration starts. A retired or
            # changed source can still use its ordinary current preparation.
            prepared_chunks = _prepare_renderer_result(
                report, sanitizer=sanitizer, visible_chars=visible_chars,
                recordwise_redaction=recordwise_redaction, renderer="json",
                locale="", projection_options=(indent, recordwise_redaction),
                native_json_projection=(indent,),
            )
            if prepared_chunks is None:
                raise ValueError("native JSON projection changed")
            with closing(prepared_chunks):
                yield from prepared_chunks

        return stored_chunks()
    return cast(Iterator[str] | None, _prepare_renderer_result(
        report, sanitizer=sanitizer, visible_chars=visible_chars,
        recordwise_redaction=recordwise_redaction, renderer="json",
        locale="", projection_options=(indent, recordwise_redaction),
        native_json_projection=(indent,),
    ))


def _native_json_result(sanitized: Report, *, indent: int | str | None) -> Generator[str, None, None] | None:
    from bundleInspector.reporter import json_reporter

    # Preparation may have invoked hooks or changed the source state. The
    # fixed projector must still be native when its private input is selected.
    if not json_reporter._native_projection_available():
        return None
    return json_reporter._project_native_json(sanitized, indent=indent)


@overload
def _prepare_renderer_result(
    report: Report, *, sanitizer: Callable[..., Report], visible_chars: int,
    recordwise_redaction: bool, renderer: str, locale: str,
    projection_options: tuple[object, ...], native_json_projection: None = None,
) -> PreparedReportCopy: ...


@overload
def _prepare_renderer_result(
    report: Report, *, sanitizer: Callable[..., Report], visible_chars: int,
    recordwise_redaction: bool, renderer: str, locale: str,
    projection_options: tuple[object, ...], native_json_projection: tuple[int | str | None],
) -> Generator[str, None, None] | None: ...


def _prepare_renderer_result(
    report: Report,
    *,
    sanitizer: Callable[..., Report],
    visible_chars: int,
    recordwise_redaction: bool,
    renderer: str,
    locale: str,
    projection_options: tuple[object, ...],
    native_json_projection: tuple[int | str | None] | None = None,
) -> PreparedReportCopy | Generator[str, None, None] | None:
    """Keep generation/source checks shared while selecting a fixed result kind."""
    from bundleInspector.reporter.source_session import (
        checked_report_sources,
        report_source_reader,
    )

    supported = type(report) is Report and _native_renderer_policy(
        sanitizer, visible_chars, recordwise_redaction, renderer,
    )
    if native_json_projection is not None and (not supported or renderer != "json"):
        return None
    if supported:
        if native_json_projection is None:
            stored = prepared_report_copy(
                report, renderer=renderer, visible_chars=visible_chars,
                locale=locale, projection_options=projection_options,
            )
            if stored is not None:
                return stored
        else:
            stored_generation = _prepared_generation(
                report, renderer=renderer, visible_chars=visible_chars,
            )
            if stored_generation is not None:
                return _native_json_result(
                    stored_generation.sanitized, indent=native_json_projection[0],
                )
    registry = _RENDERERS.get() if supported else None
    capture = None
    try:
        with checked_report_sources(report) as reader:
            generation = (
                _command_generation(
                    report, visible_chars=visible_chars,
                    recordwise_redaction=recordwise_redaction, reader=reader,
                ) if supported else None
            )
            if generation is not None:
                if native_json_projection is not None:
                    return _native_json_result(
                        generation.sanitized, indent=native_json_projection[0],
                    )
                return _renderer_copy(generation, renderer, locale, projection_options)
            source_digest = _fingerprint(report) if registry is not None and not registry.closed else None
            # Machine renderers did not historically inspect grouping fields.
            # Unknown graphs must retain that fallback without invoking hooks
            # on a custom Finding solely for this optimization. HTML preserves
            # its existing grouping behavior even when caching is unavailable.
            groups = (
                tuple(secret_group_refs(report).items())
                if source_digest is not None or renderer == "html" else ()
            )
            if source_digest is not None:
                capture = _RendererCapture(
                    report, source_digest, groups, _redaction_revision(), sanitizer,
                    visible_chars, recordwise_redaction, reader,
                    reader.read_failure_count if reader is not None else 0,
                )
            token = _RENDER_CAPTURE.set(capture)
            try:
                sanitized = sanitizer(
                    report, visible_chars=visible_chars, honor_existing_mask=False,
                    recordwise_redaction=recordwise_redaction,
                    **({"source_reader": reader} if reader is not None else {}),
                )
            finally:
                _RENDER_CAPTURE.reset(token)
        if (
            capture is not None and capture.sanitized is sanitized
            and registry is _RENDERERS.get() and registry is not None and not registry.closed
            and _native_renderer_policy(sanitizer, visible_chars, recordwise_redaction, renderer)
            and capture.revision == _redaction_revision()
            and capture.source_digest == _fingerprint(report)
            and capture.reader is report_source_reader(report)
            and capture.read_failure_count == (reader.read_failure_count if reader is not None else 0)
        ):
            generation = _RendererGeneration(
                secrets.token_hex(16), capture.source_digest, sanitized,
                capture.secret_groups, capture.revision, visible_chars, recordwise_redaction,
                reader, capture.read_failure_count,
            )
            if registry.publish(report, generation):
                if native_json_projection is not None:
                    return _native_json_result(
                        generation.sanitized, indent=native_json_projection[0],
                    )
                return _renderer_copy(generation, renderer, locale, projection_options)
        if native_json_projection is not None:
            return _native_json_result(sanitized, indent=native_json_projection[0])
        return PreparedReportCopy(sanitized, dict(groups), None)
    finally:
        if capture is not None:
            capture.source = None
