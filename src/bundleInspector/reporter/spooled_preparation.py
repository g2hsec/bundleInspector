"""Command-owned reuse of a successfully stored, finalized record generation.

The publication worker transfers its encrypted spool directly to the open
command registry. Retiring a generation removes lookup ownership; a renderer
lease keeps its files alive until that consumer finishes. No temporary file
ownership crosses an unobserved ``to_thread`` result or a process-global cache.
"""

from __future__ import annotations

import secrets
import threading
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING

from bundleInspector.storage.analysis_finding_journal import AnalysisFindingJournal, JournalFindings
from bundleInspector.storage.models import AnalysisFindingBlock, Report

if TYPE_CHECKING:
    from bundleInspector.reporter.output_policy import _OutputPolicy
    from bundleInspector.reporter.redaction import _FinalizedSpooledReport, _PreparedCommandSpool

_MAX_GENERATIONS = 4
_MAX_POLICY_GENERATIONS = 4


def _journal_descriptors(
    findings: JournalFindings,
) -> tuple[tuple[str, int, int, str], ...] | None:
    blocks = findings.blocks
    if any(type(block) is not AnalysisFindingBlock for block in blocks):
        return None
    descriptors = tuple(
        (block.generation, block.count, block.size_bytes, block.sha256) for block in blocks
    )
    if any(
        type(generation) is not str or type(count) is not int
        or type(size_bytes) is not int or type(digest) is not str
        for generation, count, size_bytes, digest in descriptors
    ):
        return None
    return descriptors


@dataclass(frozen=True, slots=True)
class _JournalStorageBinding:
    source: weakref.ReferenceType[JournalFindings] = field(repr=False)
    journal: weakref.ReferenceType[AnalysisFindingJournal] = field(repr=False)
    descriptors: tuple[tuple[str, int, int, str], ...] = field(repr=False)
    count: int

    def matches(self, findings: object) -> bool:
        journal = self.journal()
        return (
            type(findings) is JournalFindings
            and type(journal) is AnalysisFindingJournal
            and findings.journal is journal
            and len(findings) == self.count
            and _journal_descriptors(findings) == self.descriptors
        )

    def current(self) -> bool:
        return self.matches(self.source())


@dataclass(frozen=True, slots=True)
class _JournalFindingView:
    # Existing grouping and mask-policy functions consume only this iterable.
    findings: JournalFindings


@dataclass(frozen=True, slots=True)
class _StorageSpoolCapture:
    registry: _Registry = field(repr=False)
    source: weakref.ReferenceType[Report] = field(repr=False)
    source_digest: bytes = field(repr=False)
    secret_groups: tuple[tuple[int, str], ...] = field(repr=False)
    revision: tuple[object, ...] = field(repr=False)
    journal: _JournalStorageBinding | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class _Generation:
    capture: _StorageSpoolCapture = field(repr=False)
    report: _FinalizedSpooledReport = field(repr=False)
    generation: str
    policy_groups: tuple[tuple[int, str], ...] | None = field(default=None, repr=False)

    @property
    def secret_groups(self) -> tuple[tuple[int, str], ...]:
        return self.capture.secret_groups if self.policy_groups is None else self.policy_groups

    @property
    def revision(self) -> tuple[object, ...]:
        return self.capture.revision


class _Owner:
    def __init__(self, generation: _Generation, resources: ExitStack) -> None:
        self.generation = generation
        self.resources: ExitStack | None = resources
        self.leases = 0
        self.retired = False
        self.lock = threading.RLock()
        self.policies: OrderedDict[tuple[object, ...], _Owner] = OrderedDict()

    def acquire(self) -> bool:
        with self.lock:
            if self.retired:
                return False
            self.leases += 1
            return True

    def _settle(self, *, release: bool) -> None:
        resources = None
        policies: tuple[_Owner, ...] = ()
        with self.lock:
            if release:
                self.leases -= 1
            else:
                self.retired = True
                policies = tuple(self.policies.values())
                self.policies.clear()
            if self.retired and self.leases == 0:
                resources, self.resources = self.resources, None
        with ExitStack() as cleanup:
            if resources is not None:
                cleanup.callback(resources.close)
            for policy in policies:
                cleanup.callback(policy.retire)

    def retire(self) -> None:
        self._settle(release=False)

    def release(self) -> None:
        self._settle(release=True)

    def policy(self, key: tuple[object, ...]) -> _Owner | None:
        with self.lock:
            if self.retired:
                return None
            owner = self.policies.get(key)
            if owner is not None and owner.acquire():
                self.policies.move_to_end(key)
                return owner
        return None

    def publish_policy(
        self, key: tuple[object, ...], prepared: _PreparedCommandSpool, resources: ExitStack,
    ) -> _Owner | None:
        retired = []
        with self.lock:
            if self.retired:
                return None
            existing = self.policy(key)
            if existing is not None:
                return existing
            generation = _Generation(
                self.generation.capture, prepared.report, secrets.token_hex(16),
                tuple(prepared.secret_groups.items()),
            )
            owner = _Owner(generation, resources.pop_all())
            owner.acquire()
            self.policies[key] = owner
            while len(self.policies) > _MAX_POLICY_GENERATIONS:
                retired.append(self.policies.popitem(last=False)[1])
        try:
            with ExitStack() as cleanup:
                for previous in retired:
                    cleanup.callback(previous.retire)
        except BaseException:
            owner.release()
            raise
        return owner


class _Registry:
    def __init__(self) -> None:
        self.entries: OrderedDict[int, tuple[weakref.ReferenceType[Report], _Owner]] = OrderedDict()
        self.closed = False
        self.lock = threading.RLock()
        self.expiry_error: BaseException | None = None

    def close(self) -> None:
        with self.lock:
            self.closed = True
            owners = tuple(owner for _reference, owner in self.entries.values())
            self.entries.clear()
            error, self.expiry_error = self.expiry_error, None
        # Every idle owner is closed even if another cleanup raises.
        with ExitStack() as cleanup:
            for owner in owners:
                cleanup.callback(owner.retire)
            if error is not None:
                raise error

    def discard(
        self, identity: int, entry: tuple[weakref.ReferenceType[Report], _Owner],
    ) -> None:
        with self.lock:
            if self.entries.get(identity) is not entry:
                return
            self.entries.pop(identity)
        entry[1].retire()

    def publish(self, report: Report, generation: _Generation, resources: ExitStack) -> bool:
        identity = id(report)

        def expired(reference: weakref.ReferenceType[Report]) -> None:
            with self.lock:
                entry = self.entries.get(identity)
                if entry is None or entry[0] is not reference:
                    return
                self.entries.pop(identity)
                try:
                    entry[1].retire()
                except BaseException as exc:
                    # Command exit must wait for expiry cleanup to settle,
                    # including recording an error it otherwise cannot see.
                    if self.expiry_error is None:
                        self.expiry_error = exc

        reference = weakref.ref(report, expired)
        retired = []
        with self.lock:
            if self.closed:
                return False
            owner = _Owner(generation, resources.pop_all())
            previous = self.entries.pop(identity, None)
            if previous is not None:
                retired.append(previous[1])
            self.entries[identity] = (reference, owner)
            while len(self.entries) > _MAX_GENERATIONS:
                retired.append(self.entries.popitem(last=False)[1][1])
        with ExitStack() as cleanup:
            for previous_owner in retired:
                cleanup.callback(previous_owner.retire)
        return True


_SPOOLS: ContextVar[_Registry | None] = ContextVar("stored_spool_preparation", default=None)


@contextmanager
def storage_spool_session() -> Iterator[None]:
    registry = _Registry()
    token = _SPOOLS.set(registry)
    try:
        yield
    finally:
        try:
            registry.close()
        finally:
            _SPOOLS.reset(token)


def storage_spool_session_active() -> bool:
    registry = _SPOOLS.get()
    return registry is not None and not registry.closed


def capture_storage_spool(report: Report, snapshot: Report) -> _StorageSpoolCapture | None:
    from bundleInspector.reporter.prepared_snapshot import (
        _fingerprint,
        _matching_mask_policy,
        _redaction_revision,
        secret_group_refs,
    )

    registry = _SPOOLS.get()
    if registry is None or registry.closed or type(report) is not Report or type(snapshot) is not Report:
        return None
    source_digest = _fingerprint(report)
    snapshot_digest = _fingerprint(snapshot)
    if (
        source_digest is None or snapshot_digest is None
        or not _matching_mask_policy(snapshot)
        or (
            source_digest != snapshot_digest
            and _fingerprint(report, discard_invalid_proofs=True) != snapshot_digest
        )
    ):
        return None
    return _StorageSpoolCapture(
        registry, weakref.ref(report), source_digest,
        tuple(secret_group_refs(snapshot).items()), _redaction_revision(),
    )


def capture_journal_storage_spool(
    header: Report,
    snapshot: Report,
    findings: JournalFindings,
) -> _StorageSpoolCapture | None:
    """Bind native empty headers and authenticated raw rows to one future commit."""
    from bundleInspector.reporter.prepared_snapshot import _matching_mask_policy, secret_group_refs

    if (
        type(header) is not Report or type(snapshot) is not Report
        or type(header.findings) is not list or header.findings
        or type(snapshot.findings) is not list or snapshot.findings
        or type(findings) is not JournalFindings
    ):
        return None
    capture = capture_storage_spool(header, snapshot)
    if capture is None:
        return None
    frozen = JournalFindings(findings.journal, findings.blocks)
    descriptors = _journal_descriptors(frozen)
    if descriptors is None:
        return None
    binding = _JournalStorageBinding(
        weakref.ref(findings), weakref.ref(frozen.journal),
        descriptors, len(frozen),
    )
    view = _JournalFindingView(frozen)
    if not _matching_mask_policy(view):
        return None
    result = _StorageSpoolCapture(
        capture.registry, capture.source, capture.source_digest,
        tuple(secret_group_refs(view).items()), capture.revision, binding,
    )
    return result if _current(result, header) else None


def _current(capture: _StorageSpoolCapture, report: Report) -> bool:
    from bundleInspector.reporter.prepared_snapshot import _fingerprint, _redaction_revision

    return (
        capture.source() is report and capture.revision == _redaction_revision()
        and capture.source_digest == _fingerprint(report)
        and (
            capture.journal is None
            or (
                type(report.findings) is list and not report.findings
                and capture.journal.current()
            )
        )
    )


def publish_storage_spool(
    capture: _StorageSpoolCapture,
    finalized: _FinalizedSpooledReport,
    resources: ExitStack,
) -> bool:
    """Adopt worker resources after commit, or leave them with that worker."""
    from bundleInspector.reporter.redaction import _FinalizedSpooledReport

    if type(capture) is not _StorageSpoolCapture or type(finalized) is not _FinalizedSpooledReport:
        return False
    report = capture.source()
    if report is None or capture.registry.closed or not _current(capture, report):
        return False
    finalized.validate_completed()
    # Signing material belongs to the completed storage transaction. Private
    # presentation needs only the sanitized header and authenticated records.
    finalized.header.source_redaction_authority = None
    published = capture.registry.publish(
        report, _Generation(capture, finalized, secrets.token_hex(16)), resources,
    )
    if published:
        from bundleInspector.reporter.prepared_snapshot import _GENERATIONS, _LOCK

        # The same input may have been stored outside the command previously.
        # Retaining that full graph would defeat this generation's disk-backed
        # ownership even though lookups now prefer its completed records.
        with _LOCK:
            entry = _GENERATIONS.get(id(report))
            if entry is not None and entry[0]() is report:
                _GENERATIONS.pop(id(report))
    return published


def _lookup(report: Report, visible_chars: int) -> _Owner | None:
    registry = _SPOOLS.get()
    if (
        registry is None or registry.closed or type(report) is not Report
        or type(visible_chars) is not int or visible_chars != 4
    ):
        return None
    identity = id(report)
    with registry.lock:
        entry = registry.entries.get(identity)
    if entry is None or entry[0]() is not report:
        return None
    if not _current(entry[1].generation.capture, report):
        registry.discard(identity, entry)
        return None
    with registry.lock:
        if registry.closed or registry.entries.get(identity) is not entry:
            return None
        registry.entries.move_to_end(identity)
        if not entry[1].acquire():
            return None
    return entry[1]


@contextmanager
def lease_storage_spool(report: Report, *, visible_chars: int = 4) -> Iterator[_Generation | None]:
    """Pin one current generation; retirement cannot close an active consumer."""
    owner = _lookup(report, visible_chars)
    if owner is None:
        yield None
        return
    try:
        owner.generation.report.validate_completed()
        yield owner.generation
        if not _current(owner.generation.capture, report):
            registry = owner.generation.capture.registry
            with registry.lock:
                entry = registry.entries.get(id(report))
            if entry is not None and entry[1] is owner:
                registry.discard(id(report), entry)
            raise ValueError("stored presentation source changed")
        owner.generation.report.validate_completed()
    finally:
        owner.release()


def has_storage_spool(report: Report, *, visible_chars: int = 4) -> bool:
    with lease_storage_spool(report, visible_chars=visible_chars) as generation:
        return generation is not None


def _policy_key(policy: _OutputPolicy, visible_chars: int) -> tuple[object, ...] | None:
    from bundleInspector.reporter.output_policy import _OutputPolicy
    from bundleInspector.reporter.redaction import _MAX_CANONICAL_VISIBLE_CHARS

    if (
        type(policy) is not _OutputPolicy or type(visible_chars) is not int
        or not 0 <= visible_chars <= _MAX_CANONICAL_VISIBLE_CHARS
        or type(policy.severity_floor) is not int or type(policy.tier_ceiling) is not int
        or type(policy.include_snippets) is not bool or type(policy.include_ast) is not bool
        or type(policy.snippet_context_lines) is not int
    ):
        return None
    return (
        policy.severity_floor, policy.tier_ceiling, policy.include_snippets,
        policy.snippet_context_lines, policy.include_ast, visible_chars,
    )


@contextmanager
def lease_command_spool(
    report: Report,
    policy: _OutputPolicy,
    *,
    visible_chars: int,
    prepare: Callable[[ExitStack], _PreparedCommandSpool],
    journal_findings: JournalFindings | None = None,
) -> Iterator[_PreparedCommandSpool]:
    """Reuse exact policy records only while their successful commit is current.

    A policy miss prepares from raw inputs, applying filters before sanitization.
    Without a matching commit, resources remain disposable for this output.
    """
    from bundleInspector.reporter.redaction import _PreparedCommandSpool

    key = _policy_key(policy, visible_chars)
    stored = _lookup(report, 4) if key is not None else None
    if stored is not None:
        binding = stored.generation.capture.journal
        if not (
            (binding is None and journal_findings is None)
            or (binding is not None and binding.matches(journal_findings))
        ):
            stored.release()
            stored = None
    selected = None
    try:
        with ExitStack() as resources:
            generation: _Generation | None
            omits_ast = visible_chars == 4 and policy.omits_only_ast
            if stored is not None and (omits_ast or policy.passthrough and visible_chars == 4):
                generation = stored.generation
            else:
                selected = stored.policy(key) if stored is not None and key is not None else None
                if selected is None:
                    prepared = prepare(resources)
                    prepared.report.validate_completed()
                    if stored is not None and key is not None and _current(stored.generation.capture, report):
                        selected = stored.publish_policy(key, prepared, resources)
                generation = selected.generation if selected is not None else None
            if generation is not None:
                records = generation.report
                if omits_ast:
                    # The stored records hold what this output shows, and two fields more.
                    records = records.project(policy.transform_stored)
                prepared = _PreparedCommandSpool(
                    records, MappingProxyType(dict(generation.secret_groups)),
                )
            prepared.report.validate_completed()
            yield prepared
            if stored is not None and not _current(stored.generation.capture, report):
                registry = stored.generation.capture.registry
                with registry.lock:
                    entry = registry.entries.get(id(report))
                if entry is not None and entry[1] is stored:
                    registry.discard(id(report), entry)
                raise ValueError("stored presentation source changed")
            prepared.report.validate_completed()
    finally:
        # Session retirement or LRU eviction can remove lookup ownership while
        # output is suspended; each active lease still pins its own records.
        try:
            if selected is not None:
                selected.release()
        finally:
            if stored is not None:
                stored.release()
