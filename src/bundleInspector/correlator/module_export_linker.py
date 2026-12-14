"""Resolve module-export references across the files of one bundle (F02-5).

A file's analysis resolves the exports its own modules define (``rules.module_exports``). A
reference to a module that another chunk defines stays a placeholder (``${...}``) and is recorded
in the file's summary with the finding it belongs to. Before the findings are correlated (and so
before any cross-file deduplication), this linker merges the export indexes of the files of one
bundle family and writes each resolved value into its finding: ``extracted_value``,
``request_contract.url`` / ``headers`` and, when present, ``request_reconstruction``, with
``module_export_resolution`` naming the export's file and position.

A bundle family is the files that share a webpack chunk global (``self.webpackChunk<name>``) on
one origin, the chunks one runtime script of their own origin loaded, and the ES modules of one
origin. Families, modules and references are visited in sorted order, so the result does not
depend on the order the files were analyzed in, and linking again changes nothing.

Reference kinds are pluggable: a resolver for another kind (``ReferenceResolver``) receives the
references of that kind with the family they belong to.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

import structlog

from bundleInspector.rules.module_exports import (
    MODULE_EXPORT_BASIS,
    REFERENCE_KIND,
    RESOLUTION_METADATA_KEY,
    SUMMARY_VERSION,
    AppliedReference,
    ExportLeaf,
    ExportPath,
    HeaderRewrite,
    ModuleExport,
    PendingRewrite,
    Reference,
    Scalar,
    Segment,
    apply_resolution,
    resolve_export,
    same_exports,
    value_text,
)
from bundleInspector.storage.models import Finding, Severity

logger = structlog.get_logger()

# `stage_state` key of the per-file summaries kept in checkpoints.
MODULE_EXPORT_STATE_KEY = "module_export_summaries_v1"
COMPONENT = "module_export_linker"
CONFLICT_REASON = "module_export_conflict"
BUDGET_REASON = "module_link_budget_exhausted"
# Per-family bounds (F02 §10.2).
MAX_FAMILY_MODULES = 50_000
MAX_FAMILY_REFERENCES = 100_000
_SEVERITIES = frozenset(severity.value for severity in Severity)
_CONFIDENCES = frozenset({"high", "medium", "low"})
_URL_SCHEMES = frozenset({"http", "https", "file"})


# ------------------------------------------------------------------------------- summaries


@dataclass(frozen=True)
class LinkTarget:
    """One finding's request text with the references the linker may resolve."""

    finding_id: str
    rewrite: PendingRewrite


@dataclass(frozen=True)
class ExportSummary:
    """The validated summary of one analyzed file."""

    file_url: str
    file_hash: str
    chunk_globals: tuple[str, ...]
    initiators: tuple[str, ...]
    esm_module_id: str | None
    modules: Mapping[str, Mapping[ExportPath, ModuleExport]]
    conflicts: frozenset[str]
    targets: tuple[LinkTarget, ...]
    truncated: bool


def _strings(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("expected a list of strings")
    return tuple(value)


def _int(value: object) -> int:
    if type(value) is not int:
        raise ValueError("expected an integer")
    return value


def _scalar(value: object) -> str | int | float | bool:
    if isinstance(value, (str, bool, int, float)):
        return value
    raise ValueError("expected a scalar")


def _reference(data: object) -> Reference:
    if not isinstance(data, dict):
        raise ValueError("expected a reference")
    placeholder, kind, module_id, expr = (
        data.get("placeholder"), data.get("kind"), data.get("module_id"), data.get("expr"),
    )
    if not all(isinstance(item, str) for item in (placeholder, kind, module_id, expr)):
        raise ValueError("malformed reference")
    assert isinstance(placeholder, str) and isinstance(kind, str)
    assert isinstance(module_id, str) and isinstance(expr, str)
    if not placeholder or not kind:
        raise ValueError("malformed reference")
    return Reference(module_id, _strings(data.get("path")), placeholder, expr, kind)


def _segments(data: object) -> tuple[Segment, ...]:
    if not isinstance(data, list):
        raise ValueError("expected segments")
    return tuple(item if isinstance(item, str) else _reference(item) for item in data)


def _rendered(segments: Sequence[Segment]) -> str:
    return "".join(
        segment.placeholder if isinstance(segment, Reference) else segment for segment in segments
    )


def _export(data: object) -> tuple[ExportPath, ModuleExport]:
    if not isinstance(data, dict):
        raise ValueError("expected an export")
    path = _strings(data.get("path"))
    confidence = data.get("confidence")
    if confidence not in _CONFIDENCES:
        raise ValueError("malformed confidence")
    assert isinstance(confidence, str)
    line, column = _int(data.get("line")), _int(data.get("column"))
    forward = data.get("forward")
    if forward is not None:
        if not isinstance(forward, dict) or not isinstance(forward.get("module_id"), str):
            raise ValueError("malformed forward")
        return path, ModuleExport(
            {}, line, column, confidence, (forward["module_id"], _strings(forward.get("path"))),
        )
    leaves: dict[ExportPath, ExportLeaf] = {}
    raw_leaves = data.get("leaves")
    if not isinstance(raw_leaves, list):
        raise ValueError("malformed leaves")
    for leaf in raw_leaves:
        if not isinstance(leaf, list) or len(leaf) != 4:
            raise ValueError("malformed leaf")
        leaves[_strings(leaf[0])] = ExportLeaf(_scalar(leaf[1]), _int(leaf[2]), _int(leaf[3]))
    return path, ModuleExport(leaves, line, column, confidence)


def _target(data: object) -> LinkTarget:
    if not isinstance(data, dict):
        raise ValueError("expected a rewrite")
    finding_id, value, severity = data.get("finding_id"), data.get("value"), data.get("severity")
    if not isinstance(finding_id, str) or not finding_id or not isinstance(value, str):
        raise ValueError("malformed rewrite")
    if severity not in _SEVERITIES or type(data.get("contract_url")) is not bool:
        raise ValueError("malformed rewrite")
    assert isinstance(severity, str)
    url = _segments(data.get("url"))
    if _rendered(url) != value:
        raise ValueError("rewrite segments do not render its value")
    headers: list[HeaderRewrite] = []
    for header in data.get("headers") or []:
        if not isinstance(header, dict) or not isinstance(header.get("name"), str) or not isinstance(
            header.get("value"), str
        ):
            raise ValueError("malformed header rewrite")
        segments = _segments(header.get("segments"))
        if _rendered(segments) != header["value"]:
            raise ValueError("header segments do not render its value")
        headers.append(HeaderRewrite(header["name"], header["value"], segments))
    return LinkTarget(finding_id, PendingRewrite(value, url, bool(data["contract_url"]), tuple(headers), severity))


def parse_summary(data: object) -> ExportSummary:
    """Validate one summary (``rules.module_exports.module_export_summary`` output)."""
    if not isinstance(data, dict) or data.get("version") != SUMMARY_VERSION:
        raise ValueError("unsupported summary")
    file_url, file_hash = data.get("file_url"), data.get("file_hash")
    if not isinstance(file_url, str) or not file_url or not isinstance(file_hash, str) or not file_hash:
        raise ValueError("malformed summary identity")
    esm_module_id = data.get("esm_module_id")
    if esm_module_id is not None and not isinstance(esm_module_id, str):
        raise ValueError("malformed module id")
    modules: dict[str, dict[ExportPath, ModuleExport]] = {}
    for module in data.get("modules") or []:
        if not isinstance(module, dict) or not isinstance(module.get("id"), str):
            raise ValueError("malformed module")
        exports = module.get("exports")
        if not isinstance(exports, list):
            raise ValueError("malformed exports")
        modules[module["id"]] = dict(_export(export) for export in exports)
    truncated = data.get("truncated", False)
    if type(truncated) is not bool:
        raise ValueError("malformed truncation flag")
    return ExportSummary(
        file_url=file_url,
        file_hash=file_hash,
        chunk_globals=_strings(data.get("chunk_globals", [])),
        initiators=_strings(data.get("initiators", [])),
        esm_module_id=esm_module_id,
        modules=modules,
        conflicts=frozenset(_strings(data.get("conflicts", []))),
        targets=tuple(_target(item) for item in data.get("rewrites") or []),
        truncated=truncated,
    )


class ModuleExportSummaries:
    """One module-export summary per analyzed file version, keyed by (content hash, URL).

    Adding the summary of a file again (a retried or re-analyzed asset) replaces the earlier one.
    """

    def __init__(self) -> None:
        self._summaries: dict[tuple[str, str], tuple[dict[str, Any], ExportSummary]] = {}
        self.rejected = 0

    def __len__(self) -> int:
        return len(self._summaries)

    def __iter__(self) -> Iterator[ExportSummary]:
        for key in sorted(self._summaries):
            yield self._summaries[key][1]

    def add(self, summary: object) -> bool:
        """Keep the summary analysis returned for one asset; False for none or a malformed one."""
        if summary is None:
            return False
        try:
            parsed = parse_summary(summary)
        except ValueError:
            self.rejected += 1
            return False
        assert isinstance(summary, dict)
        self._summaries[parsed.file_hash, parsed.file_url] = (summary, parsed)
        return True

    def to_state(self) -> list[dict[str, Any]]:
        """JSON data for a checkpoint, in a deterministic order."""
        return [self._summaries[key][0] for key in sorted(self._summaries)]

    def restore(self, state: object) -> None:
        """Add the summaries of `to_state` output read back from a checkpoint."""
        if state is None:
            return
        if not isinstance(state, list):
            self.rejected += 1
            return
        for summary in state:
            self.add(summary)


# ------------------------------------------------------------------------------- resolution


@dataclass(frozen=True)
class ResolvedReference:
    """The text one reference stands for, and where that text is defined."""

    value: str
    basis: str
    asset_url: str
    line: int
    column: int
    confidence: str
    # The value ``value`` is the text of, when the resolver knows it (an export's scalar).
    scalar: Scalar | None = None


@dataclass(frozen=True)
class LinkFamily:
    """The files of one bundle family and their merged module exports."""

    members: tuple[ExportSummary, ...]
    # module id -> (exports, URL of the file that defines them)
    modules: Mapping[str, tuple[Mapping[ExportPath, ModuleExport], str]]
    conflicts: frozenset[str]

    def exports(self, module_id: str) -> Mapping[ExportPath, ModuleExport] | None:
        entry = self.modules.get(module_id)
        return entry[0] if entry is not None else None


class ReferenceResolver(Protocol):
    """Resolves the references of one kind within a bundle family (pluggable, e.g. member paths)."""

    kind: str

    def resolve(self, family: LinkFamily, reference: Reference) -> ResolvedReference | None:
        """The text ``reference`` stands for, or None to leave it unresolved."""
        ...


class ModuleExportResolver:
    """``kind="module_export"``: ``require(module_id)`` followed by the reference's path."""

    kind = REFERENCE_KIND

    def resolve(self, family: LinkFamily, reference: Reference) -> ResolvedReference | None:
        resolution = resolve_export(
            family.exports, reference.module_id, reference.path, excluded=family.conflicts,
        )
        if resolution is None:
            return None
        entry = family.modules.get(resolution.module_id)
        if entry is None:
            return None
        return ResolvedReference(
            value_text(resolution.value), MODULE_EXPORT_BASIS, entry[1],
            resolution.line, resolution.column, resolution.confidence, scalar=resolution.value,
        )


@dataclass(frozen=True)
class LinkRewrite:
    """What linking changes in one finding."""

    finding_id: str
    before: str
    after: str
    headers: tuple[tuple[str, str, str], ...]  # (name, value before, value after)
    severity: str
    applied: tuple[AppliedReference, ...]


@dataclass(frozen=True)
class LinkPlan:
    rewrites: Mapping[str, LinkRewrite]
    events: tuple[dict[str, Any], ...]


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _family_keys(summary: ExportSummary, asset_urls: frozenset[str]) -> list[tuple[str, ...]]:
    origin = _origin(summary.file_url)
    keys: list[tuple[str, ...]] = [("asset", summary.file_hash, summary.file_url)]
    keys.extend(("chunk_global", origin, name) for name in summary.chunk_globals)
    if summary.file_url in asset_urls:
        keys.append(("runtime", summary.file_url))
    keys.extend(
        ("runtime", initiator)
        for initiator in summary.initiators
        if initiator in asset_urls and _origin(initiator) == origin
    )
    esm_origins = {
        _origin(reference.module_id)
        for target in summary.targets
        for reference in target.rewrite.references()
        if urlsplit(reference.module_id).scheme.lower() in _URL_SCHEMES
    }
    if summary.esm_module_id:
        esm_origins.add(_origin(summary.esm_module_id))
    keys.extend(("esm", esm_origin) for esm_origin in sorted(esm_origins))
    return keys


def bundle_families(
    summaries: Iterable[ExportSummary], asset_urls: Iterable[str] = (),
) -> list[tuple[ExportSummary, ...]]:
    """The summaries grouped by bundle family, each family and family list in sorted order."""
    members = sorted(summaries, key=lambda item: (item.file_url, item.file_hash))
    urls = frozenset(asset_urls)
    parent: dict[tuple[str, ...], tuple[str, ...]] = {}

    def find(key: tuple[str, ...]) -> tuple[str, ...]:
        root = key
        while parent.setdefault(root, root) != root:
            root = parent[root]
        while parent[key] != root:
            parent[key], key = root, parent[key]
        return root

    member_keys = []
    for summary in members:
        keys = _family_keys(summary, urls)
        member_keys.append(keys[0])
        first = find(keys[0])
        for key in keys[1:]:
            other = find(key)
            if other != first:
                parent[max(first, other)] = min(first, other)
                first = min(first, other)
    grouped: dict[tuple[str, ...], list[ExportSummary]] = {}
    for summary, key in zip(members, member_keys, strict=True):
        grouped.setdefault(find(key), []).append(summary)
    return sorted(
        (tuple(group) for group in grouped.values()),
        key=lambda group: (group[0].file_url, group[0].file_hash),
    )


def _merged_family(members: tuple[ExportSummary, ...]) -> tuple[LinkFamily, int]:
    """The family's modules (the first sorted copy of each), conflicts, and modules over budget."""
    module_ids = sorted({module_id for member in members for module_id in member.modules})
    admitted = frozenset(module_ids[:MAX_FAMILY_MODULES])
    overflow = max(0, len(module_ids) - MAX_FAMILY_MODULES)
    modules: dict[str, tuple[Mapping[ExportPath, ModuleExport], str]] = {}
    conflicts: set[str] = set()
    for member in members:
        conflicts.update(member.conflicts)
        for module_id, exports in sorted(member.modules.items()):
            if module_id not in admitted:
                continue
            existing = modules.get(module_id)
            if existing is None:
                modules[module_id] = (exports, member.file_url)
            elif not same_exports(existing[0], exports):
                conflicts.add(module_id)
    return LinkFamily(members, modules, frozenset(conflicts)), overflow


def _event(reason: str, count: int) -> dict[str, Any]:
    """An analysis note: the endpoint is still reported, with its placeholder."""
    return {
        "component": COMPONENT,
        "reason": reason,
        "partial_results": True,
        "coverage_preserved": True,
        "affected_count": count,
    }


def plan_module_export_links(
    summaries: Iterable[ExportSummary],
    *,
    asset_urls: Iterable[str] = (),
    resolvers: Sequence[ReferenceResolver] | None = None,
) -> LinkPlan:
    """The rewrite of every finding whose references resolve, from the summaries alone."""
    by_kind: dict[str, ReferenceResolver] = {}
    for resolver in (ModuleExportResolver(), *(resolvers or ())):
        by_kind[resolver.kind] = resolver
    rewrites: dict[str, LinkRewrite] = {}
    conflicted = 0
    over_budget = 0
    for members in bundle_families(summaries, asset_urls):
        family, overflow = _merged_family(members)
        over_budget += overflow + sum(1 for member in members if member.truncated)
        references = 0
        for member in members:
            for target in sorted(member.targets, key=lambda item: item.finding_id):
                count = sum(1 for _ in target.rewrite.references())
                if references + count > MAX_FAMILY_REFERENCES:
                    over_budget += count
                    continue
                references += count
                rewrite, blocked = _link_target(family, member, target, by_kind)
                conflicted += blocked
                if rewrite is not None:
                    rewrites[target.finding_id] = rewrite
    events = []
    if conflicted:
        events.append(_event(CONFLICT_REASON, conflicted))
    if over_budget:
        events.append(_event(BUDGET_REASON, over_budget))
    return LinkPlan(rewrites, tuple(events))


def _link_target(
    family: LinkFamily,
    member: ExportSummary,
    target: LinkTarget,
    resolvers: Mapping[str, ReferenceResolver],
) -> tuple[LinkRewrite | None, int]:
    blocked = 0
    applied: list[AppliedReference] = []

    def render(segments: Sequence[Segment], kind: str, header: str | None) -> str:
        nonlocal blocked
        pieces = []
        for segment in segments:
            if not isinstance(segment, Reference):
                pieces.append(segment)
                continue
            resolver = resolvers.get(segment.kind)
            resolved = resolver.resolve(family, segment) if resolver is not None else None
            if resolved is None:
                if segment.kind == REFERENCE_KIND and segment.module_id in family.conflicts:
                    blocked += 1
                pieces.append(segment.placeholder)
                continue
            pieces.append(resolved.value)
            applied.append(AppliedReference(
                segment.expr, segment.module_id, segment.path, segment.placeholder, resolved.value,
                resolved.asset_url, resolved.line, resolved.column, resolved.confidence, kind, header,
                resolved.basis, scalar=resolved.scalar,
            ))
        return "".join(pieces)

    rewrite = target.rewrite
    after = render(rewrite.url, "url", None)
    headers = tuple(
        (header.name, header.value, render(header.segments, "header", header.name))
        for header in rewrite.headers
    )
    if not applied:
        return None, blocked
    return LinkRewrite(
        target.finding_id, rewrite.value, after,
        tuple(header for header in headers if header[1] != header[2]),
        rewrite.severity, tuple(applied),
    ), blocked


# ---------------------------------------------------------------------------------- applying


class LinkApplier:
    """Writes planned rewrites into findings, in place; a finding already linked is unchanged."""

    def __init__(self, plan: LinkPlan) -> None:
        self.plan = plan
        self.linked = 0
        self._detector: Any = None

    def __call__(self, finding: Finding) -> bool:
        rewrite = self.plan.rewrites.get(finding.id)
        if rewrite is None or not self._applicable(finding, rewrite):
            return False
        if self._detector is None:
            from bundleInspector.rules.detectors.endpoints import EndpointDetector

            self._detector = EndpointDetector()
        _apply(finding, rewrite, self._detector)
        self.linked += 1
        return True

    @staticmethod
    def _applicable(finding: Finding, rewrite: LinkRewrite) -> bool:
        if finding.extracted_value != rewrite.before:
            return False
        recorded = finding.metadata.get(RESOLUTION_METADATA_KEY)
        references = recorded.get("references") if isinstance(recorded, dict) else None
        if isinstance(references, list) and all(
            reference.to_json() in references for reference in rewrite.applied
        ):
            return False
        return True


def _apply(finding: Finding, rewrite: LinkRewrite, detector: Any) -> None:
    from bundleInspector.reporter.redaction import sanitize_finding_copy
    from bundleInspector.rules.base import RuleResult

    contract = finding.metadata.get("request_contract")
    contract = dict(contract) if isinstance(contract, dict) else None
    current_headers = contract.get("headers") if contract is not None else None
    header_values = {
        name: after
        for name, before, after in rewrite.headers
        if isinstance(current_headers, dict) and current_headers.get(name) == before
    }
    applied = [
        reference for reference in rewrite.applied
        if reference.target == "url" or reference.header in header_values
    ]
    had_idor = "idor_candidate" in finding.tags
    apply_resolution(finding, rewrite.before, rewrite.after, header_values, applied, contract)
    if rewrite.after != rewrite.before:
        base = Severity(rewrite.severity)
        expected = Severity.LOW if had_idor and base == Severity.INFO else base
        result = RuleResult(
            rule_id=finding.rule_id, category=finding.category, severity=base,
            confidence=finding.confidence, title=finding.title, description=finding.description,
            extracted_value=finding.extracted_value, value_type=finding.value_type,
            line=finding.evidence.line, column=finding.evidence.column,
            tags=list(finding.tags), metadata=dict(finding.metadata),
        )
        detector.refresh_path_parameters(result)
        finding.tags = result.tags
        finding.metadata = result.metadata
        if finding.severity == expected:
            finding.severity = result.severity
    # The resolved text crosses the same credential-safe boundary as text found in the file.
    sanitized = sanitize_finding_copy(finding)
    finding.extracted_value = sanitized.extracted_value
    finding.title = sanitized.title
    finding.description = sanitized.description
    finding.metadata = sanitized.metadata


def link_module_exports(
    findings: list[Finding],
    summaries: Iterable[ExportSummary],
    *,
    asset_urls: Iterable[str] = (),
    resolvers: Sequence[ReferenceResolver] | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Resolve the references of in-memory findings in place: (findings linked, events)."""
    plan = plan_module_export_links(summaries, asset_urls=asset_urls, resolvers=resolvers)
    if not plan.rewrites:
        return 0, list(plan.events)
    applier = LinkApplier(plan)
    for finding in findings:
        applier(finding)
    if applier.linked:
        logger.info("module_exports_linked", count=applier.linked)
    return applier.linked, list(plan.events)
