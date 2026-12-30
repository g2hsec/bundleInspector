"""Give a finalized report its stored form, within the report projection budget (R2-01b).

Until here each finding carries the file-level metadata of its file
(`core.asset_analyzer._FILE_METADATA_KEYS`: imports, exports, call graph, ...), which correlation
reads. In a report the same tables on every finding of a file only cost time, memory and disk (half
a megabyte of minified script: about 300 KB on each of 97 findings), so every report keeps them
once: within each file the first finding (canonical order) carries them, and every other finding of
that file names it in ``metadata["file_metadata_ref"]`` (the id of that finding). A finding whose
values differ (a rule may write one of these keys itself) keeps its own.

Every report projection (storage snapshot, renderer sanitizer, journal capture) walks the report
under one request-wide traversal budget (`reporter.redaction._MODEL_PROJECTION_FIELD_LIMIT` units:
one per model field and one per container entry); above it the projection fails closed and the scan
would end without any report. This module estimates the units a report will consume
(`projection_units`, never below the redaction layer's own count) and shrinks a report that would
fail:

* stage 0, only when the header alone (everything but the findings) would fail every projection:
  the header lists clusters, correlations and assets (assets no finding references first) are
  shortened from their end until the header leaves the findings up to half of the target --
  coverage loss (`report_entries_dropped`);
* stage 1, only if over the budget with its file-level metadata kept once: the lowest-value findings are dropped (effective risk
  tier, effective severity, confidence, category, then the later finding first); the canonical
  order of the kept findings is unchanged -- coverage loss. In a multi-target report each target
  first keeps its own top ``TARGET_PROTECTED_FINDINGS`` findings (same order): a protected
  finding is dropped only once every unprotected one is gone (F01 §9.6), and the drop issue
  counts the dropped findings per target.

The redaction budget and its fail-closed backstop are unchanged: nothing here bypasses redaction.
"""

from __future__ import annotations

import hashlib
import marshal
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, TypeVar, cast

from pydantic import BaseModel

from bundleInspector.storage.models import (
    Category,
    Confidence,
    Finding,
    Report,
    ReportSummary,
    RiskTier,
    Severity,
)

if TYPE_CHECKING:
    from bundleInspector.storage.analysis_finding_journal import (
        AnalysisFindingDegradation,
        JournalFindings,
    )

_Findings = TypeVar("_Findings", list[Finding], "JournalFindings")

FILE_METADATA_ELIDED_CODE: Final = "report_file_metadata_elided"
FINDINGS_DROPPED_CODE: Final = "report_findings_dropped"
# Stage 0: entries of a header list left out because the header alone exceeded the budget.
ENTRIES_DROPPED_CODE: Final = "report_entries_dropped"
# The header lists stage 0 shortens, in this order.
HEADER_LISTS: Final[tuple[str, ...]] = ("clusters", "correlations", "assets")
FILE_METADATA_REF_KEY: Final = "file_metadata_ref"
# The analysis journal could keep a file's file-level metadata on none of its findings (record
# limit): correlation of that file has no call graph / import metadata -- coverage loss.
ANALYSIS_FILE_METADATA_DROPPED_CODE: Final = "analysis_file_metadata_dropped"
# Share of the projection limit a fitted report is reduced to: margin for the issue added after
# the fit, publication markers and estimate slack.
FIT_TARGET_RATIO: Final = 0.8
# A report is fitted only when its estimate exceeds the limit minus this headroom (later header
# additions such as presentation markers and the fit issue itself), i.e. when it would fail.
FIT_TRIGGER_HEADROOM: Final = 32_768
# Stage 1 of a multi-target report: the findings of each target protected from dropping until
# every unprotected finding is gone (its highest-value ones, at most this many).
TARGET_PROTECTED_FINDINGS: Final = 200

_TIER_VALUE: Final = {RiskTier.P0.value: 4, RiskTier.P1.value: 3, RiskTier.P2.value: 2, RiskTier.P3.value: 1}
_SEVERITY_VALUE: Final = {
    Severity.CRITICAL.value: 5, Severity.HIGH.value: 4, Severity.MEDIUM.value: 3,
    Severity.LOW.value: 2, Severity.INFO.value: 1,
}
_CONFIDENCE_VALUE: Final = {Confidence.HIGH.value: 3, Confidence.MEDIUM.value: 2, Confidence.LOW.value: 1}
_CATEGORY_VALUE: Final = {
    Category.SECRET.value: 8, Category.SINK.value: 7, Category.ENDPOINT.value: 6,
    Category.UPLOAD.value: 5, Category.CONFIG.value: 4, Category.FLAG.value: 3,
    Category.DOMAIN.value: 2, Category.DEBUG.value: 1,
}


def _projection_limit() -> int:
    from bundleInspector.reporter import redaction

    return int(redaction._MODEL_PROJECTION_FIELD_LIMIT)


def _file_metadata_keys() -> tuple[str, ...]:
    from bundleInspector.core.asset_analyzer import _FILE_METADATA_KEYS

    return _FILE_METADATA_KEYS


def file_level_metadata(findings: Iterable[Finding]) -> dict[str, dict[str, Any]]:
    """Finding id -> the file-level metadata values of its file, as before the report shared them.

    A finding that names a carrier (`FILE_METADATA_REF_KEY`) gets that finding's own objects.
    """
    keys = _file_metadata_keys()
    own: dict[str, dict[str, Any]] = {}
    references: dict[str, str] = {}
    for finding in findings:
        metadata = finding.metadata
        values = {key: metadata[key] for key in keys if key in metadata}
        if values:
            own[finding.id] = values
        elif type(reference := metadata.get(FILE_METADATA_REF_KEY)) is str:
            references[finding.id] = reference
    return own | {name: own[carrier] for name, carrier in references.items() if carrier in own}


class _Estimator:
    """Units a projection consumes for one graph, mirroring `_storage_core_model_snapshot`.

    A model costs its field count, a dict/list/tuple/set its length; scalars and opaque values
    cost nothing (they are never expanded). The redaction walk stops at depth 12 and at cycles;
    this count does not, so it is never below the redaction layer's own. Containers are memoized
    by identity: a shared container is counted at every reference, but walked once.
    """

    def __init__(self) -> None:
        from bundleInspector.reporter import redaction

        self._model_fields = redaction._model_fields_for
        self._child_fields = redaction._STORAGE_MODEL_CHILD_FIELDS
        self._memo: dict[int, int] = {}
        self._keepalive: list[Any] = []

    def model(self, value: BaseModel, trusted_type: type[BaseModel], *, skip: str | None = None) -> int:
        fields = self._model_fields(trusted_type)
        units = len(fields)
        children = self._child_fields.get(trusted_type, {})
        for name in fields:
            if name == skip:
                continue
            item = value.__dict__.get(name) if hasattr(value, "__dict__") else getattr(value, name, None)
            child_type = children.get(name)
            if child_type is not None and item is not None:
                if isinstance(item, BaseModel):
                    units += self.model(item, child_type)
                    continue
                if type(item) in (list, tuple):
                    units += len(item) + sum(
                        self.model(member, child_type) if isinstance(member, BaseModel) else self.value(member)
                        for member in item
                    )
                    continue
            if isinstance(item, BaseModel):
                units += self.model(item, type(item))
                continue
            units += self.value(item)
        return units

    def value(self, root: Any) -> int:
        if type(root) not in (dict, list, tuple, set, frozenset):
            return 0
        cached = self._memo.get(id(root))
        if cached is not None:
            return cached
        # Post-order over the container graph with an explicit stack (no recursion limit).
        stack: list[tuple[Any, bool]] = [(root, False)]
        active: set[int] = set()
        while stack:
            node, expanded = stack.pop()
            node_id = id(node)
            if expanded:
                active.discard(node_id)
                members = node.values() if type(node) is dict else node
                total = len(node)
                for member in members:
                    if type(member) in (dict, list, tuple, set, frozenset):
                        total += self._memo.get(id(member), 0)
                    elif isinstance(member, BaseModel):
                        total += self.model(member, type(member))
                self._memo[node_id] = total
                self._keepalive.append(node)
                continue
            if node_id in self._memo or node_id in active:
                continue
            active.add(node_id)
            stack.append((node, True))
            members = node.values() if type(node) is dict else node
            for member in members:
                if type(member) in (dict, list, tuple, set, frozenset) and id(member) not in self._memo:
                    stack.append((member, False))
        return self._memo.get(id(root), 0)


def projection_units(report: Report, findings: Iterable[Finding] | None = None) -> int:
    """Estimated units of one report projection (header plus every finding)."""
    estimator = _Estimator()
    rows = report.findings if findings is None else findings
    units = estimator.model(report, Report, skip="findings")
    count = 0
    for finding in rows:
        units += estimator.model(finding, Finding)
        count += 1
    return units + count


@dataclass(slots=True)
class ReportFit:
    """What a fit changed; empty (`changed` False) for a report that already fits."""

    findings_total: int = 0
    units_after: int = 0
    projection_limit: int = 0
    # Findings that name the finding of their file that carries the file-level metadata. This is the
    # ordinary form of a report, not an issue.
    elided_findings: int = 0
    dropped: int = 0
    dropped_by_category: dict[str, int] = field(default_factory=dict)
    dropped_by_effective_tier: dict[str, int] = field(default_factory=dict)
    # Stage 1 of a multi-target report: target id -> dropped findings attributed to it.
    dropped_by_target: dict[str, int] = field(default_factory=dict)
    # Stage 0: header list name -> (entries before, entries left out).
    header_dropped: dict[str, tuple[int, int]] = field(default_factory=dict)

    @property
    def changed(self) -> bool:
        return bool(self.elided_findings or self.dropped or self.header_dropped)

    def issues(self) -> list[dict[str, Any]]:
        """Completeness issues (code, message, affected_count, details) of the stages used."""
        issues: list[dict[str, Any]] = []
        for name in HEADER_LISTS:
            if name not in self.header_dropped:
                continue
            total, dropped = self.header_dropped[name]
            issues.append({
                "code": ENTRIES_DROPPED_CODE,
                "message": f"Report {name} were left out: the report without its findings exceeded the "
                           "projection budget",
                "affected_count": dropped,
                "details": {
                    "field": name, "total": total, "kept": total - dropped,
                    "projection_limit": self.projection_limit,
                },
            })
        if self.dropped:
            details: dict[str, Any] = {
                "findings_total": self.findings_total,
                "findings_kept": self.findings_total - self.dropped,
                "findings_dropped": self.dropped,
                "dropped_by_category": dict(sorted(self.dropped_by_category.items())),
                "dropped_by_effective_tier": dict(sorted(self.dropped_by_effective_tier.items())),
                "projection_limit": self.projection_limit,
                "estimated_units": self.units_after,
            }
            if self.dropped_by_target:
                details["dropped_by_target"] = dict(sorted(self.dropped_by_target.items()))
            issues.append({
                "code": FINDINGS_DROPPED_CODE,
                "message": "The lowest-value findings were left out to fit the report",
                "affected_count": self.dropped,
                "details": details,
            })
        return issues


# File, content and the digest of the file-level metadata values.
_Group = tuple[str, str, bytes]


class _FileValues:
    """The file-level metadata values of rows read one after the other.

    The rows of a file share one object per value (journal rows within a page), so each value is
    digested and counted once: by identity while the row that owns it is recent, else by digest.
    """

    _MAX_UNITS: Final = 1 << 18

    def __init__(self, keys: tuple[str, ...]) -> None:
        self.keys = keys
        self._recent: dict[tuple[tuple[str, int], ...], tuple[bytes, list[Any]]] = {}
        self._recent_units = 0
        self._units: dict[bytes, int] = {}

    def of(self, metadata: Mapping[str, Any]) -> tuple[bytes, int]:
        """The digest of a row's file-level values (empty without any) and their units."""
        present = [key for key in self.keys if key in metadata]
        if not present:
            return b"", 0
        values = [metadata[key] for key in present]
        identity = tuple((key, id(value)) for key, value in zip(present, values, strict=True))
        known = self._recent.get(identity)
        if known is not None:
            return known[0], self._units[known[0]]
        content = list(zip(present, values, strict=True))
        try:
            encoded = marshal.dumps(content, 2)  # version 2: a value's bytes depend on its content only
        except ValueError:  # not plain JSON-shaped data
            encoded = repr(content).encode("utf-8", errors="surrogatepass")
        digest = hashlib.sha256(encoded).digest()
        units = self._units.get(digest)
        if units is None:
            estimator = _Estimator()
            units = self._units[digest] = len(present) + sum(map(estimator.value, values))
        while self._recent and self._recent_units + units > self._MAX_UNITS:
            oldest = next(iter(self._recent))
            self._recent_units -= self._units[self._recent.pop(oldest)[0]]
        self._recent[identity] = digest, values
        self._recent_units += units
        return digest, units


def _group(finding: Finding, digest: bytes) -> _Group:
    return finding.evidence.file_url or "", finding.evidence.file_hash or "", digest


def _referring(metadata: Mapping[str, Any], keys: tuple[str, ...], carrier: str) -> dict[str, Any]:
    """A finding's metadata with its file's values left to the finding ``carrier``."""
    reduced = {key: value for key, value in metadata.items() if key not in keys}
    reduced[FILE_METADATA_REF_KEY] = carrier
    return reduced


class FileMetadataSharing:
    """The stored form of findings read one after the other: a file's metadata on its first one."""

    def __init__(self) -> None:
        self._files = _FileValues(_file_metadata_keys())
        self._carriers: dict[_Group, str] = {}
        self._last: tuple[_Group, str] | None = None

    def share(self, finding: Finding) -> None:
        """Leave the file-level metadata of ``finding`` to its carrier, when the file has one."""
        self._last = None
        digest, _units = self._files.of(finding.metadata)
        if not digest:
            return
        group = _group(finding, digest)
        carrier = self._carriers.get(group)
        if carrier is None:
            self._last = group, finding.id
        else:
            finding.metadata = _referring(finding.metadata, self._files.keys, carrier)

    def stored(self) -> None:
        """The last finding was kept: from now on it is the carrier of its file, if it has the values."""
        if self._last is not None:
            self._carriers.setdefault(*self._last)
            self._last = None


@dataclass(slots=True)
class _Row:
    index: int
    id: str
    group: _Group
    units: int
    metadata_units: int
    has_metadata: bool
    # A finding stored without its file's values names the one that has them.
    reference: str | None
    value: tuple[int, int, int, int, int]
    category: str
    tier: str
    targets: tuple[str, ...] = ()


def _row(files: _FileValues, index: int, finding: Finding) -> _Row:
    from bundleInspector.core.triage import finding_effective_risk_tier, finding_effective_severity

    metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
    digest, metadata_units = files.of(metadata)
    reference = metadata.get(FILE_METADATA_REF_KEY)
    # Rows are read one at a time: a memo of its own keeps no decoded row alive.
    estimator = _Estimator()
    own = {key: value for key, value in metadata.items() if not digest or key not in files.keys}
    tier = finding_effective_risk_tier(finding)
    severity = finding_effective_severity(finding)
    category = finding.category.value
    return _Row(
        index=index,
        id=finding.id,
        group=_group(finding, digest),
        units=estimator.model(finding, Finding, skip="metadata") + estimator.value(own) + metadata_units + 1,
        metadata_units=metadata_units,
        has_metadata=bool(digest),
        reference=reference if not digest and type(reference) is str else None,
        value=(
            _TIER_VALUE.get(tier or "", 0),
            _SEVERITY_VALUE.get(severity, 0),
            _CONFIDENCE_VALUE.get(finding.confidence.value, 0),
            _CATEGORY_VALUE.get(category, 0),
            -index,
        ),
        category=category,
        tier=tier or "none",
        targets=tuple(finding.target_ids),
    )


def _shared_units(row: _Row) -> int:
    """A row's units when another finding carries its file-level metadata."""
    return row.units - row.metadata_units + (1 if row.has_metadata else 0)


def _group_units(rows: Iterable[_Row]) -> dict[_Group, int]:
    """What each file adds to `_shared_units`: its values on one finding, which names no other."""
    return {row.group: row.metadata_units - 1 for row in rows if row.has_metadata}


def _protected_rows(rows: list[_Row]) -> set[int]:
    """Indexes of each target's top ``TARGET_PROTECTED_FINDINGS`` rows (empty without targets)."""
    by_target: dict[str, list[_Row]] = {}
    for row in rows:
        for target in row.targets:
            by_target.setdefault(target, []).append(row)
    protected: set[int] = set()
    for members in by_target.values():
        members.sort(key=lambda item: item.value, reverse=True)
        protected.update(row.index for row in members[:TARGET_PROTECTED_FINDINGS])
    return protected


def _fit_header(
    estimator: _Estimator, header: Report, header_units: int, rows: list[_Row],
) -> tuple[int, dict[str, tuple[int, int]]]:
    """Stage 0: shorten the header lists of a report whose header alone would fail every projection.

    Only when the header (everything but the findings) exceeds the limit minus the fit headroom; the
    findings keep what their stage-1 estimate needs, up to half of the target. Clusters, then
    correlations, then assets are shortened from their end (assets that no finding's evidence names
    go first). Returns the header's new estimate and what each list lost.
    """
    from bundleInspector.reporter import redaction

    limit = _projection_limit()
    if header_units <= limit - FIT_TRIGGER_HEADROOM:
        return header_units, {}
    target = int(limit * FIT_TARGET_RATIO)
    findings_units = sum(map(_shared_units, rows)) + sum(_group_units(rows).values())
    header_target = target - min(findings_units, target // 2)
    children = redaction._STORAGE_MODEL_CHILD_FIELDS.get(Report, {})
    named = {row.group[:2] for row in rows}
    dropped: dict[str, tuple[int, int]] = {}
    for name in HEADER_LISTS:
        if header_units <= header_target:
            break
        entries = list(getattr(header, name) or [])
        child = children.get(name)
        costs = [
            (estimator.model(entry, child) if child is not None and isinstance(entry, BaseModel)
             else estimator.value(entry)) + 1
            for entry in entries
        ]
        order = list(range(len(entries) - 1, -1, -1))
        if name == "assets":
            order.sort(key=lambda position: (entries[position].url, entries[position].content_hash) in named)
        removed: set[int] = set()
        for position in order:
            if header_units <= header_target:
                break
            removed.add(position)
            header_units -= costs[position]
        if removed:
            setattr(header, name, [entry for position, entry in enumerate(entries) if position not in removed])
            dropped[name] = (len(entries), len(removed))
    return header_units, dropped


def _recount_header(header: Report, header_dropped: dict[str, tuple[int, int]]) -> None:
    """Keep the summary's list counts equal to the shortened lists."""
    if "assets" in header_dropped:
        header.summary.total_js_files = len(header.assets)
    if "correlations" in header_dropped:
        header.summary.total_correlations = len(header.correlations)
    if "clusters" in header_dropped:
        header.summary.total_clusters = len(header.clusters)


@dataclass(slots=True)
class _Plan:
    fit: ReportFit
    kept: set[int]
    # Row index -> id of the finding that carries its file-level metadata.
    references: dict[int, str]
    # Row index -> index of the left out row whose file-level metadata it carries from now on.
    moved: dict[int, int]

    @property
    def changes_rows(self) -> bool:
        return bool(self.references or self.moved or self.fit.dropped)


def _join_references(rows: list[_Row]) -> dict[int, _Group]:
    """The group of each row that names a carrier (`reference`), when that row has the metadata."""
    by_id = {row.id: row for row in rows}
    joined: dict[int, _Group] = {}
    for row in rows:
        carrier: _Row | None = row
        seen: set[str] = set()
        while carrier is not None and carrier.reference is not None and carrier.id not in seen:
            seen.add(carrier.id)
            carrier = by_id.get(carrier.reference)
        if carrier is not None and carrier is not row and carrier.has_metadata:
            joined[row.index] = carrier.group
    return joined


def _plan(header_units: int, rows: list[_Row]) -> _Plan:
    limit = _projection_limit()
    fit = ReportFit(findings_total=len(rows), projection_limit=limit)
    group_metadata = _group_units(rows)
    joined = _join_references(rows)
    groups = {row.index: row.group for row in rows if row.has_metadata} | joined
    units = header_units + sum(map(_shared_units, rows)) + sum(group_metadata.values())
    kept = {row.index for row in rows}
    if units > limit - FIT_TRIGGER_HEADROOM:
        # Stage 1: drop the lowest-value findings until the estimate is below the target.
        target = int(limit * FIT_TARGET_RATIO)
        members: dict[_Group, int] = {}
        for group in groups.values():
            members[group] = members.get(group, 0) + 1
        protected = _protected_rows(rows)
        for row in sorted(rows, key=lambda item: (item.index in protected, item.value)):
            if units <= target:
                break
            kept.discard(row.index)
            units -= _shared_units(row)
            if row.index in groups:
                group = groups[row.index]
                members[group] -= 1
                if not members[group]:
                    units -= group_metadata[group]
            fit.dropped += 1
            fit.dropped_by_category[row.category] = fit.dropped_by_category.get(row.category, 0) + 1
            fit.dropped_by_effective_tier[row.tier] = fit.dropped_by_effective_tier.get(row.tier, 0) + 1
            for target_id in row.targets:
                fit.dropped_by_target[target_id] = fit.dropped_by_target.get(target_id, 0) + 1
    # The first kept row with the values carries them; without one, the first row that named them.
    carriers: dict[_Group, _Row] = {}
    for row in rows:
        if row.index in kept and row.has_metadata:
            carriers.setdefault(row.group, row)
    moved: dict[int, int] = {}
    sources = {row.group: row.index for row in reversed(rows) if row.has_metadata}
    references: dict[int, str] = {}
    for row in rows:
        if row.index not in kept or row.index not in groups:
            continue
        group = groups[row.index]
        if group not in carriers:
            carriers[group] = row
            moved[row.index] = sources[group]
        elif carriers[group] is not row and row.reference != carriers[group].id:
            references[row.index] = carriers[group].id
            fit.elided_findings += row.has_metadata
    fit.units_after = units
    return _Plan(fit=fit, kept=kept, references=references, moved=moved)


def _fitted(
    finding: Finding, index: int, plan: _Plan, keys: tuple[str, ...], source: Callable[[int], Finding],
) -> Finding:
    if index in plan.moved:
        carrier = source(plan.moved[index]).metadata
        metadata = {key: value for key, value in finding.metadata.items() if key != FILE_METADATA_REF_KEY}
        metadata.update((key, carrier[key]) for key in keys if key in carrier)
    elif index in plan.references:
        metadata = _referring(finding.metadata, keys, plan.references[index])
    else:
        return finding
    finding.metadata = metadata
    return finding


def journal_degradation_issues(degradation: AnalysisFindingDegradation) -> list[dict[str, Any]]:
    """Completeness issues for findings the analysis journal stored by R2-01b's rule because their
    record exceeded the record limit, or left out at a journal quota
    (`storage.analysis_finding_journal.AnalysisFindingDegradation`).

    Each issue counts findings in ``affected_count`` (merged occurrences add up); its details only
    name the limit or quota, so repeated drains never disagree.
    """
    from bundleInspector.storage import analysis_finding_journal as journal
    from bundleInspector.storage.report_record_spool import MAX_RECORD_BYTES

    details = {"reason": "journal_record_limit", "record_limit_bytes": MAX_RECORD_BYTES}
    issues: list[dict[str, Any]] = []
    if degradation.elided_findings:
        issues.append({
            "code": FILE_METADATA_ELIDED_CODE, "stage": "analyze", "retryable": False,
            "message": "Findings over the analysis record limit were stored without the file-level "
                       "metadata another finding of their file carries",
            "affected_count": degradation.elided_findings, "details": dict(details),
        })
    if degradation.metadata_dropped_findings:
        issues.append({
            "code": ANALYSIS_FILE_METADATA_DROPPED_CODE, "stage": "analyze", "retryable": False,
            "message": "File-level metadata over the analysis record limit could not be stored on any "
                       "finding of its file; correlation of that file has no call graph or import metadata",
            "affected_count": degradation.metadata_dropped_findings, "details": dict(details),
        })
    dropped = sum(degradation.dropped_findings.values())
    if dropped:
        issues.append({
            "code": FINDINGS_DROPPED_CODE, "stage": "analyze", "retryable": False,
            "message": "Findings over the analysis record limit even without file-level metadata were left out",
            "affected_count": dropped, "details": dict(details),
        })
    quotas = {
        journal.QUOTA_BYTES: ("byte quota", {"quota_bytes": journal.MAX_JOURNAL_BYTES}),
        journal.QUOTA_ENTRIES: ("directory entry quota", {"quota_entries": journal.MAX_DIRECTORY_ENTRIES}),
        journal.QUOTA_BLOCKS: ("page quota", {"quota_pages": journal.ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS}),
    }
    for reason in sorted(degradation.quota_dropped):
        count = degradation.quota_dropped[reason]
        name, quota = quotas[reason]
        if count:
            issues.append({
                "code": FINDINGS_DROPPED_CODE, "stage": "analyze", "retryable": False,
                "message": f"Findings were left out: the analysis journal reached its {name}",
                "affected_count": count, "details": {"reason": reason, **quota},
            })
    return issues


def fit_report_to_projection_budget(report: Report) -> ReportFit:
    """Give a native finalized report its stored form in place; returns what changed.

    The caller records `ReportFit.issues()` in the report's completeness and recomputes the
    summary when `changed` is set.
    """
    keys = _file_metadata_keys()
    estimator = _Estimator()
    header_units = estimator.model(report, Report, skip="findings")
    findings = list(report.findings)
    files = _FileValues(keys)
    rows = [_row(files, index, finding) for index, finding in enumerate(findings)]
    header_units, header_dropped = _fit_header(estimator, report, header_units, rows)
    plan = _plan(header_units, rows)
    plan.fit.header_dropped = header_dropped
    if plan.changes_rows:
        # A moved carrier's values are read from the row that is left out, which stays as it was.
        report.findings = [
            _fitted(finding, index, plan, keys, findings.__getitem__)
            for index, finding in enumerate(findings)
            if index in plan.kept
        ]
    return plan.fit


def fit_journal_report_to_projection_budget(
    header: Report, findings: JournalFindings,
) -> tuple[JournalFindings, ReportFit]:
    """The same for a finalized journal report: the changed rows go to new journal rows.

    Returns the input `JournalFindings` when no row changes; otherwise a new `JournalFindings` over
    the same journal with the kept rows, and the header's summary recounted for them.
    """
    from bundleInspector.storage.analysis_finding_journal import JournalFindings

    keys = _file_metadata_keys()
    estimator = _Estimator()
    header_units = estimator.model(header, Report, skip="findings")
    files = _FileValues(keys)
    rows = [_row(files, index, finding) for index, finding in enumerate(findings)]
    del files
    header_units, header_dropped = _fit_header(estimator, header, header_units, rows)
    plan = _plan(header_units, rows)
    plan.fit.header_dropped = header_dropped
    if not plan.changes_rows:
        _recount_header(header, header_dropped)
        return findings, plan.fit
    summary = ReportSummary(
        total_js_files=len(header.assets),
        findings_by_severity={severity.value: 0 for severity in Severity},
        findings_by_category={category.value: 0 for category in Category},
        findings_by_tier={tier.value: 0 for tier in RiskTier},
        total_correlations=len(header.correlations),
        total_clusters=len(header.clusters),
    )

    fitted_findings = JournalFindings(findings.journal, derived=True)
    # The last yielded row, counted once the journal stored it: R2-01b's record limit or a journal
    # quota may leave it out (`JournalFindings.accepted`).
    pending: list[tuple[Finding, int]] = []

    def settle() -> None:
        while pending:
            fitted, accepted = pending.pop()
            if fitted_findings.accepted == accepted:
                continue
            summary.total_findings += 1
            for severity in Severity:
                summary.findings_by_severity[severity.value] += fitted.severity == severity
            for category in Category:
                summary.findings_by_category[category.value] += fitted.category == category
            for tier in RiskTier:
                summary.findings_by_tier[tier.value] += fitted.risk_tier == tier

    def kept_rows() -> Iterator[Finding]:
        for index, finding in enumerate(findings):
            settle()
            if index not in plan.kept:
                continue
            fitted = _fitted(finding, index, plan, keys, findings.__getitem__)
            pending.append((fitted, fitted_findings.accepted))
            yield fitted
        settle()

    fitted_findings.extend(kept_rows())
    header.summary = summary
    return fitted_findings, plan.fit


def fit_report_for_projection(
    report: Report,
    findings: _Findings,
    record_issue: Callable[..., None],
) -> tuple[_Findings, ReportFit]:
    """Give a finalized report (native list or journal rows) its stored form; record the stages used.

    `record_issue(code=..., message=..., affected_count=..., details=...)` adds one completeness
    issue (the caller's own issue store); the caller then rebuilds the report's completeness when
    `ReportFit.changed` is set. Returns the findings to continue with (the native report's list,
    or new journal rows) and the fit.
    """
    from bundleInspector.storage.analysis_finding_journal import JournalFindings

    fitted: Any
    if type(findings) is JournalFindings:
        fitted, fit = fit_journal_report_to_projection_budget(report, findings)
    else:
        fit = fit_report_to_projection_budget(report)
        fitted = report.findings
        if fit.changed:
            report.compute_summary()
    for issue in fit.issues():
        record_issue(**issue)
        if issue["message"] not in report.warnings:
            report.warnings.append(issue["message"])
    return cast(_Findings, fitted), fit
