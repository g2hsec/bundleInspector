"""
Light per-asset analysis module (enh: light-module split).

Holds the pure parse -> IR -> rules -> annotate -> map logic for a SINGLE asset, extracted
verbatim from Orchestrator so parallel workers can import it WITHOUT dragging in the browser
(playwright) / network (httpx) stack. Windows uses spawn: every worker re-imports its module
graph, so keeping this module free of collector/httpx imports is what makes
BUNDLEINSPECTOR_PARALLEL fan-out cheap. Findings are byte-identical to the serial path
because these method bodies are unchanged.
"""

from __future__ import annotations

import hashlib
import json
import weakref
from asyncio import CancelledError
from collections.abc import Callable, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from typing import TYPE_CHECKING, Any, Concatenate, Literal, ParamSpec, Protocol, TypeVar, cast

import structlog

from bundleInspector.core.analysis_deadline import (
    ANALYSIS_DEADLINE_REASON,
    AnalysisDeadlineReached,
    deadline_checkpoint,
    soft_deadline_passed,
)
from bundleInspector.core.dedup import SOURCE_ALIAS_URLS_METADATA_KEY, source_alias_urls
from bundleInspector.core.delivered_positions import (
    deliver_finding_positions,
    deliver_summary_positions,
)
from bundleInspector.core.informational_events import is_informational_event, status_events
from bundleInspector.core.ir_cache_runtime import build_cached_ir
from bundleInspector.core.parse_cache_runtime import ir_cache_access
from bundleInspector.core.performance_metrics import current_collector, measured_span
from bundleInspector.core.request_urls import (
    ExecutionPage,
    absolutize_findings,
    execution_page_json,
    execution_pages,
    user_base_pages,
)
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.normalizer.sourcemap import SourceMapResolver
from bundleInspector.parser.export_scopes import (
    ExportScopeIndex,
    build_commonjs_default_object_export_members,
    build_commonjs_export_metadata,
    build_commonjs_named_object_export_members,
    build_commonjs_re_export_bindings,
    build_commonjs_require_bindings,
    build_default_object_export_members,
    build_export_scope_map,
    build_named_object_export_members,
    build_re_export_bindings,
)
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.analysis_lease import analysis_lease
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.ast_json import ast_json_sha256
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Severity,
)

if TYPE_CHECKING:
    from bundleInspector.core.dedup import DedupCache
    from bundleInspector.core.secret_suppression_canary import (
        SecretSuppressionCanaryRequestV1,
    )
    from bundleInspector.core.semantic_sarg import SargMaterialization
    from bundleInspector.normalizer.line_mapping import LineMapper
    from bundleInspector.normalizer.sourcemap import SourceMapInfo
    from bundleInspector.parser.ir_builder import IRBuilder
    from bundleInspector.parser.js_parser import ParseResult
    from bundleInspector.parser.language import LanguageHint
    from bundleInspector.rules.engine import RuleEngine
    from bundleInspector.storage.models import FunctionDef, IntermediateRepresentation

logger = structlog.get_logger(__name__)

_MAX_VIRTUAL_SOURCE_EVENTS = 256
_MAX_SOURCE_OCCURRENCES = 256
_MAX_EVENT_DETAILS = 32
_MAX_VIRTUAL_SOURCES = 512
_MAX_VIRTUAL_SOURCE_BYTES = 20 * 1024 * 1024
# F-05 §10: the budget of a first-party asset collected without the default limits
# (`collection_limits.analysis_unbounded`), whose application sources go before its dependencies.
_MAX_FIRST_PARTY_VIRTUAL_SOURCES = 4096
_MAX_FIRST_PARTY_VIRTUAL_SOURCE_BYTES = 256 * 1024 * 1024
_DEPENDENCY_SOURCE_MARKERS = ("node_modules/", "webpack/runtime", "webpack/bootstrap")
_virtual_source_partial_observation: ContextVar[list[bool] | None] = ContextVar(
    "virtual_source_partial_observation", default=None
)
_ASSET_ENRICHMENT_SUMMARY = (
    "asset analysis incomplete (component=asset_enrichment; reason=failed)"
)
# Finding metadata `_annotate_finding_metadata` derives from the file, not from the finding.
_FILE_METADATA_KEYS = (
    "imports",
    "dynamic_imports",
    "import_bindings",
    "re_export_bindings",
    "exports",
    "export_scopes",
    "default_object_exports",
    "named_object_exports",
    "call_names",
    "scoped_calls",
    "call_graph",
    "scope_parents",
)


def virtual_source_limits(unbounded: bool = False) -> tuple[int, int]:
    """``(sources, bytes)`` one asset's item analyzes as virtual sources at most.

    ``unbounded``: the asset is first-party and collected without the default limits (F-05 §10).
    """
    if unbounded:
        return _MAX_FIRST_PARTY_VIRTUAL_SOURCES, _MAX_FIRST_PARTY_VIRTUAL_SOURCE_BYTES
    return _MAX_VIRTUAL_SOURCES, _MAX_VIRTUAL_SOURCE_BYTES


def _is_dependency_source(source_path: str) -> bool:
    """A bundled dependency or bundler runtime source (analyzed after the application's own)."""
    normalized = source_path.replace("\\", "/").lower()
    return any(marker in normalized for marker in _DEPENDENCY_SOURCE_MARKERS)


def virtual_source_work_bytes(sourcemap: object, *, unbounded: bool = False) -> int:
    """Bytes of original sources one work item analyzes as virtual sources (an upper bound).

    The work item that analyzes a script also analyzes its map's ``sourcesContent`` entries
    (`AssetAnalyzer._analyze_virtual_sources`, at most ``_MAX_VIRTUAL_SOURCE_BYTES`` of them), so
    its work window counts these bytes with the script's (R4-04). A parsed map counts the UTF-8
    bytes of its nonblank sources (supplemental and sectioned ones included, a duplicate counted
    again); a map held as an authenticated artifact (isolated and local execution) counts that
    artifact's size, which contains every source it holds. Either is a deterministic function of
    the input and is bounded by the admission limit, so the walk stops there.
    """
    byte_cap = virtual_source_limits(unbounded)[1]
    from bundleInspector.core.remote_asset_lifetime import SourceMapSnapshotReference
    from bundleInspector.normalizer.sourcemap import SourceMapInfo
    from bundleInspector.storage.sourcemap_reference import ParsedSourceMapReference

    if type(sourcemap) is SourceMapSnapshotReference:
        size = sourcemap.size
    elif type(sourcemap) is ParsedSourceMapReference:
        size = sourcemap.source.size
    elif isinstance(sourcemap, SourceMapInfo):
        size = 0
        pending: list[tuple[SourceMapInfo, int]] = [(sourcemap, 0)]
        while pending and size < byte_cap:
            current, depth = pending.pop()
            contents = [*current.supplemental_sources.values(), *current.sources_content]
            for content in contents:
                if isinstance(content, str) and content and not content.isspace():
                    size += len(content) if content.isascii() else len(content.encode("utf-8", "surrogatepass"))
                    if size >= byte_cap:
                        break
            if depth < 4:
                pending.extend((section.sourcemap, depth + 1) for section in current.sections)
    else:
        return 0
    return min(max(0, size), byte_cap) if type(size) is int else 0


@dataclass(frozen=True, slots=True)
class VirtualSourceOutcome:
    """What the own work item of one original source produced (R4-04).

    ``completed``: the findings, incompleteness events and semantic SARG materializations of
    `AssetAnalyzer._analyze_one_virtual_source`, in its order; ``failed``: it raised
    (``exception_type``); ``deadline``: its window ended first. `AssetAnalyzer._analyze_virtual_sources`
    merges an outcome exactly as it merges a source it analyzes itself.
    """

    status: Literal["completed", "failed", "deadline"]
    findings: tuple[Finding, ...] = ()
    events: tuple[dict[str, Any], ...] = ()
    sarg: tuple[SargMaterialization, ...] = ()
    exception_type: str = ""


def virtual_source_key(source_path: str, content: str) -> tuple[str, str]:
    """The identity and analysis order of one original source: its path and its text's SHA-256."""
    return source_path, hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()


def _eligible_virtual_sources(
    sources: Mapping[Any, Any], *, unbounded: bool = False,
) -> list[tuple[str, str, tuple[str, str]]]:
    """The nonblank original sources of a map, as (path, content, key), in analysis order.

    ``unbounded`` (F-05 §10) puts the application's sources before bundled dependencies and the
    bundler runtime, each group in the same key order.
    """
    eligible = []
    for source_path, content in sources.items():
        if isinstance(content, str) and content.strip():
            path = str(source_path)
            eligible.append((path, content, virtual_source_key(path, content)))
    eligible.sort(key=lambda item: item[2])
    if unbounded:
        eligible.sort(key=lambda item: _is_dependency_source(item[0]))
    return eligible


def admitted_virtual_sources(
    sourcemap: SourceMapInfo | None, *, unbounded: bool = False,
) -> list[tuple[str, str, tuple[str, str]]]:
    """The original sources `AssetAnalyzer._analyze_virtual_sources` analyzes when no deadline stops
    it: the eligible ones, in order, within the per-asset source and byte limits (the first-party
    limits when ``unbounded``, F-05 §10)."""
    if not sourcemap:
        return []
    try:
        sources = SourceMapResolver().get_original_sources(sourcemap)
    except Exception:
        # The asset's own work item discloses the extraction failure.
        return []
    source_cap, byte_cap = virtual_source_limits(unbounded)
    admitted = []
    count = size = 0
    for path, content, key in _eligible_virtual_sources(sources or {}, unbounded=unbounded):
        content_bytes = len(content.encode("utf-8", "surrogatepass"))
        if count >= source_cap or size + content_bytes > byte_cap:
            continue
        count += 1
        size += content_bytes
        admitted.append((path, content, key))
    return admitted


class _VirtualSourceItemFailed(Exception):
    """A source whose own work item raised; disclosed as that source's failure."""

    def __init__(self, exception_type: str) -> None:
        super().__init__(exception_type)
        self.exception_type = exception_type


# The finish-instant check of the import-alias walk runs once per this many visited nodes.
_ALIAS_WALK_DEADLINE_MASK = 4095


@dataclass(frozen=True, slots=True)
class _FileMetadata:
    """File-level metadata of one IR that `_annotate_finding_metadata` attaches to findings."""

    imports: list[str]
    dynamic_imports: list[str]
    import_bindings: list[dict[str, Any]]
    re_export_bindings: list[dict[str, object]]
    exports: list[str]
    export_scopes: dict[str, list[str]]
    default_object_exports: list[str]
    named_object_exports: dict[str, list[str]]
    call_names: list[str]
    scoped_calls: dict[str, list[str]]
    call_graph: Any
    scope_parents: dict[str, list[str]]
    function_defs: list[FunctionDef]


def _file_metadata_release(
    analyzer: weakref.ReferenceType[AssetAnalyzer],
) -> Callable[[weakref.ReferenceType[Any]], None]:
    """Weak-reference callback that drops an analyzer's file-metadata memo with its IR."""

    def release(reference: weakref.ReferenceType[Any]) -> None:
        owner = analyzer()
        if owner is not None and owner._file_metadata_memo is not None:
            if owner._file_metadata_memo[0] is reference:
                owner._file_metadata_memo = None

    return release


def _innermost_enclosing_scopes(defs: Sequence[FunctionDef]) -> list[str | None]:
    """For each def, the scope of the narrowest def of another scope whose range contains it.

    The same answer as comparing every def with every def: among the defs ``c`` with
    ``c.line <= d.line``, ``c.end_line >= d.end_line`` and ``c.scope != d.scope``, the one with the
    smallest ``(c.end_line - c.line, c.line, position)``; ``None`` when there is none. An offline
    sweep by start line over a Fenwick tree indexed by end line (largest first) whose nodes keep
    the best entry and the best entry of another scope than it: O(n log n) instead of O(n^2).
    """
    count = len(defs)
    ends = sorted({func_def.end_line for func_def in defs}, reverse=True)
    rank = {end: position + 1 for position, end in enumerate(ends)}
    size = len(ends)
    best: list[tuple[int, int, int, str] | None] = [None] * (size + 1)
    other: list[tuple[int, int, int, str] | None] = [None] * (size + 1)

    def add(
        node_best: tuple[int, int, int, str] | None,
        node_other: tuple[int, int, int, str] | None,
        entry: tuple[int, int, int, str] | None,
    ) -> tuple[tuple[int, int, int, str] | None, tuple[int, int, int, str] | None]:
        if entry is None:
            return node_best, node_other
        if node_best is None:
            return entry, None
        if entry[:3] < node_best[:3]:
            return entry, (node_best if node_best[3] != entry[3] else node_other)
        if entry[3] != node_best[3] and (node_other is None or entry[:3] < node_other[:3]):
            return node_best, entry
        return node_best, node_other

    by_start = sorted(range(count), key=lambda position: defs[position].line)
    answers: list[str | None] = [None] * count
    inserted = 0
    for position in by_start:
        func_def = defs[position]
        while inserted < count and defs[by_start[inserted]].line <= func_def.line:
            candidate_position = by_start[inserted]
            candidate = defs[candidate_position]
            entry = (
                candidate.end_line - candidate.line,
                candidate.line,
                candidate_position,
                candidate.scope,
            )
            slot = rank[candidate.end_line]
            while slot <= size:
                best[slot], other[slot] = add(best[slot], other[slot], entry)
                slot += slot & -slot
            inserted += 1
        found_best: tuple[int, int, int, str] | None = None
        found_other: tuple[int, int, int, str] | None = None
        slot = rank[func_def.end_line]
        while slot > 0:
            found_best, found_other = add(found_best, found_other, best[slot])
            found_best, found_other = add(found_best, found_other, other[slot])
            slot -= slot & -slot
        if found_best is not None and found_best[3] != func_def.scope:
            answers[position] = found_best[3]
        elif found_other is not None and found_other[3] != func_def.scope:
            answers[position] = found_other[3]
    return answers


class AssetFindings(list[Finding]):
    """Findings of one analyzed asset that also carry the asset's cross-module summaries.

    It is an ordinary list of findings for every existing consumer (worker tuples, pickling,
    extending an aggregate); `cross_module_summary` rides along for the callers that connect DOM
    flows across ES modules (`correlator.cross_module_taint`), `module_export_summary` for the
    callers that resolve bundler module exports across chunks (`correlator.module_export_linker`),
    and `technology_summary` for the server information of the scan (`core.server_info`).
    Only an asset that has such a summary is returned as this type.
    """

    cross_module_summary: dict[str, Any] | None = None
    module_export_summary: dict[str, Any] | None = None
    technology_summary: dict[str, Any] | None = None


def _cross_module_summary_event() -> dict[str, Any]:
    """The asset's own findings are complete; its links to other modules could not be recorded."""
    return {
        "component": "cross_module_taint",
        "reason": "summary_failed",
        "partial_results": True,
    }


def _module_export_summary_event() -> dict[str, Any]:
    """The asset's own findings are complete; its module exports could not be recorded."""
    return {
        "component": "module_export_linker",
        "reason": "summary_failed",
        "partial_results": True,
    }


def _member_path_summary_event() -> dict[str, Any]:
    """The asset's own findings are complete; its global member paths could not be recorded."""
    return {
        "component": "location_urls",
        "phase": "member_paths",
        "reason": "summary_failed",
        "partial_results": True,
    }


_Params = ParamSpec("_Params")
_Result = TypeVar("_Result")


def _measure_standalone_work(
    function: Callable[Concatenate[AssetAnalyzer, JSAsset, LineMapper | None, SourceMapInfo | None, _Params], _Result],
) -> Callable[Concatenate[AssetAnalyzer, JSAsset, LineMapper | None, SourceMapInfo | None, _Params], _Result]:
    """Observe the raw-byte asset boundary without altering its return or failure."""
    @wraps(function)
    def observed(
        self: AssetAnalyzer, asset: JSAsset, line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None, *args: _Params.args, **kwargs: _Params.kwargs,
    ) -> _Result:
        collector = current_collector()
        if collector is None:
            return function(self, asset, line_mapper, sourcemap, *args, **kwargs)
        with collector._work_scope("asset") as mark_complete:
            content = asset.content
            byte_count = len(content) if isinstance(content, bytes) else None
            collector.work("asset", "admitted", bytes_count=byte_count)
            try:
                result = function(self, asset, line_mapper, sourcemap, *args, **kwargs)
            except BaseException as error:
                status = "cancelled" if isinstance(error, (CancelledError, KeyboardInterrupt)) else "failed"
                collector.work("asset", status, bytes_count=byte_count)
                collector.incomplete("component_incomplete")
                raise
            status = "partial" if not asset.parse_success or asset.parse_errors else "completed"
            collector.work("asset", status, bytes_count=byte_count)
            if status == "partial":
                collector.incomplete("component_incomplete")
            mark_complete()
            return result
    return observed


class _VirtualAnalysis(Protocol):
    def __call__(
        self, analyzer: AssetAnalyzer, /, sourcemap: SourceMapInfo | None, is_first_party: bool,
        parent_findings: list[Finding] | None = None, *,
        incomplete_events: list[dict[str, Any]] | None = None,
        semantic_sarg_sink: list[SargMaterialization] | None = None,
        outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None = None,
        _work_complete: Callable[[], None] | None = None,
    ) -> list[Finding]: ...


_VirtualFunction = TypeVar("_VirtualFunction", bound=_VirtualAnalysis)


def _measure_virtual_work(function: _VirtualFunction) -> _VirtualFunction:
    """Keep each producer's completion proof local, including nested calls."""
    @wraps(function)
    def observed(
        analyzer: AssetAnalyzer, sourcemap: SourceMapInfo | None, is_first_party: bool,
        parent_findings: list[Finding] | None = None, *,
        incomplete_events: list[dict[str, Any]] | None = None,
        semantic_sarg_sink: list[SargMaterialization] | None = None,
        outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None = None,
        _work_complete: Callable[[], None] | None = None,
    ) -> list[Finding]:
        collector = current_collector()
        if collector is None:
            return function(
                analyzer, sourcemap, is_first_party, parent_findings,
                incomplete_events=incomplete_events, semantic_sarg_sink=semantic_sarg_sink,
                outcomes=outcomes, _work_complete=_work_complete,
            )
        with collector._work_scope("virtual_source") as mark_complete:
            return function(
                analyzer, sourcemap, is_first_party, parent_findings,
                incomplete_events=incomplete_events, semantic_sarg_sink=semantic_sarg_sink,
                outcomes=outcomes, _work_complete=mark_complete,
            )
    return cast(_VirtualFunction, observed)


def _asset_enrichment_event() -> dict[str, Any]:
    """Return the stable, secret-free enrichment completeness event."""
    return {
        "component": "asset_enrichment",
        "reason": "failed",
        "partial_results": True,
    }


def _ir_incomplete_event() -> dict[str, Any]:
    """Return the stable final-IR completeness event shared by every analysis path."""
    return {
        "component": "intermediate_representation",
        "reason": "truncated",
        "partial_results": True,
    }


def _append_unique_analysis_event(
    events: list[dict[str, Any]],
    event: dict[str, Any],
) -> None:
    if event not in events:
        events.append(event)


def _virtual_source_hash(source_path: str, content: str) -> str:
    """Bind virtual evidence identity to both its logical path and exact source content."""
    digest = hashlib.sha256()
    digest.update(source_path.encode("utf-8", "surrogatepass"))
    digest.update(b"\0")
    digest.update(content.encode("utf-8", "surrogatepass"))
    return digest.hexdigest()[:16]


def _append_virtual_source_event(
    events: list[dict[str, Any]] | None,
    event: dict[str, Any],
) -> None:
    """Append one bounded, unique event without suppressing a diagnostic-cap disclosure."""
    if events is None:
        return
    observation = _virtual_source_partial_observation.get()
    if observation is not None and not is_informational_event(event):
        observation[0] = True
    if event.get("component") == "virtual_source_provenance" and event.get("reason") == "occurrence_cap":
        for existing in events:
            if (
                existing.get("component") == event["component"]
                and existing.get("reason") == event["reason"]
                and existing.get("source_hash") == event["source_hash"]
                and existing.get("occurrence_cap") == event["occurrence_cap"]
            ):
                existing["occurrence_count"] = max(existing.get("occurrence_count", 0), event["occurrence_count"])
                return
    if event in events:
        return
    virtual_count = sum(
        1
        for existing in events
        if isinstance(existing, dict)
        and (
            str(existing.get("component", "")).startswith("virtual_source")
            or existing.get("virtual_source") is True
        )
        and existing.get("reason") != "diagnostic_cap"
    )
    if virtual_count < _MAX_VIRTUAL_SOURCE_EVENTS:
        events.append(event)
        return
    capped = {
        "component": "virtual_source",
        "reason": "diagnostic_cap",
        "partial_results": True,
        "event_cap": _MAX_VIRTUAL_SOURCE_EVENTS,
    }
    if capped not in events:
        events.append(capped)


def _virtual_event_summary(event: dict[str, Any]) -> str | None:
    component = str(event.get("component", ""))
    if component == "asset_enrichment" and event.get("reason") == "failed":
        return _ASSET_ENRICHMENT_SUMMARY
    if not component.startswith("virtual_source"):
        if event.get("reason") == ANALYSIS_DEADLINE_REASON and component:
            # One line per asset for every rule the work deadline left incomplete (the rules are
            # named by their own issues); the window is a configured value, not a measurement.
            seconds = event.get("deadline_seconds")
            if isinstance(seconds, (int, float)) and not isinstance(seconds, bool):
                return f"analysis deadline reached ({seconds:g}s): rule analysis incomplete"
            return "analysis deadline reached: rule analysis incomplete"
        return None
    parts = [
        f"component={component}",
        f"reason={event.get('reason', 'incomplete')}",
    ]
    for key in ("source_hash", "backend", "error_count", "event_cap"):
        if key in event:
            parts.append(f"{key}={event[key]}")
    return "virtual source analysis incomplete (" + "; ".join(parts) + ")"


class _AssetParser(Protocol):
    def parse(self, code: str, /, *, language_hint: LanguageHint | None = None) -> ParseResult: ...


class AssetAnalyzer:
    """Per-asset analyzer carrying only the collaborators the moved logic uses.

    Its only state is a weak memo of the file-level metadata of the IR annotated last, so the
    findings of an asset and the positions of its cross-module summary share one computation; the
    memo never keeps an IR alive.
    """

    _file_metadata_memo: tuple[weakref.ReferenceType[Any], _FileMetadata] | None = None
    # Nodes visited by the import-alias walks; see `_collect_import_alias_bindings`.
    _alias_walk_nodes = 0

    def __init__(
        self,
        parser: _AssetParser,
        ir_builder: IRBuilder,
        rule_engine: RuleEngine,
        dedup: DedupCache,
        local_base_url: str | None = None,
        *,
        first_party_unbounded: bool = False,
    ) -> None:
        self.parser = parser
        self.ir_builder = ir_builder
        self.rule_engine = rule_engine
        self.dedup = dedup
        self.local_base_url = local_base_url
        # `crawler.first_party_unbounded`: a first-party asset's analysis uses the F-05 budgets.
        self.first_party_unbounded = bool(first_party_unbounded)
        # The same policy decides the first-party base64 rescan caps (F04 §10.2).
        rule_engine.first_party_unbounded = self.first_party_unbounded

    def analysis_unbounded(self, is_first_party: object) -> bool:
        """Whether an asset's analysis uses the first-party budgets (F-05 §10).

        ``is_first_party`` is the asset's ``JSAsset.is_first_party``, which every analysis payload
        carries; see `collection_limits.analysis_unbounded`.
        """
        return is_first_party is True and self.first_party_unbounded

    def execution_pages(self, asset: JSAsset | None, file_url: str) -> tuple[ExecutionPage, ...]:
        """The pages a file's findings resolve their request URLs in (F02-8).

        A collected asset ran in the pages its discovery paths name (`execution_pages`). A local
        file ran in none; ``analyze --base-url`` analyzes it as loaded by that page (basis
        ``user_base_url``). Without a page, no URL is concretized.
        """
        pages = execution_pages(asset) if asset is not None else ()
        if not pages and self.local_base_url and file_url.startswith("file:"):
            return user_base_pages(self.local_base_url)
        return pages

    def _absolutize_request_urls(
        self,
        findings: list[Finding],
        pages: Sequence[ExecutionPage],
        file_url: str,
        events: list[dict[str, Any]],
    ) -> None:
        """`absolutize_findings`, degrading to an enrichment note instead of losing findings.

        Like the cross-module summary, it runs outside the per-asset phase spans: each asset
        records exactly one ``annotate`` span, and this pass also covers virtual-source findings.
        """
        try:
            absolutize_findings(findings, pages)
        except Exception as e:
            logger.warning(
                "finding_enrichment_error",
                url=file_url[:120],
                exception_type=type(e).__name__,
            )
            _append_unique_analysis_event(events, _asset_enrichment_event())

    def _apply_mappings(
        self,
        findings: list[Finding],
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
    ) -> None:
        """Apply position mappings using an explicit line_mapper/sourcemap (no self state),
        so per-asset analysis can run in a worker process without the orchestrator's maps."""
        resolver = SourceMapResolver()
        original_sources = resolver.get_original_sources(sourcemap) if sourcemap else {}

        for finding in findings:
            # DQ-P07: the sourcemap's mappings describe the GENERATED (minified) coordinate space.
            # The parser runs on the beautified/normalized asset, so finding.evidence.line/column are
            # normalized coords; the LineMapper reconstructs the generated coords from them. Use those
            # for the sourcemap lookup -- passing the raw normalized coords mis-resolves any beautified
            # asset. For an identity mapper the generated coords equal the finding coords.
            gen_line, gen_col = finding.evidence.line, finding.evidence.column
            if line_mapper and finding.evidence.line > 0:
                gen_line, gen_col = line_mapper.get_original(
                    finding.evidence.line,
                    finding.evidence.column,
                )
                if (gen_line, gen_col) != (
                    finding.evidence.line,
                    finding.evidence.column,
                ):
                    finding.evidence.original_line = gen_line
                    finding.evidence.original_column = gen_col

            if not sourcemap or finding.evidence.line <= 0:
                continue

            position = resolver.get_original_position(
                sourcemap,
                gen_line,
                gen_col,
            )
            if not position:
                continue

            finding.evidence.original_file_url = position.source
            finding.evidence.original_line = position.line
            finding.evidence.original_column = position.column

            source_content = original_sources.get(position.source)
            if source_content and "decoded_payload" not in finding.metadata:
                snippet, snippet_lines = self._build_snippet(
                    source_content,
                    position.line,
                )
                finding.metadata["original_snippet"] = snippet
                finding.metadata["original_snippet_lines"] = list(snippet_lines)
        if line_mapper is not None:
            deliver_finding_positions(findings, line_mapper)

    def _analyze_one_virtual_source(
        self,
        source_path: str,
        content: str,
        is_first_party: bool,
        *,
        incomplete_events: list[dict[str, Any]] | None = None,
        semantic_sarg_sink: list[SargMaterialization] | None = None,
    ) -> list[Finding]:
        """Parse + analyze a single original (pre-minification) source as its own virtual asset."""
        file_hash = _virtual_source_hash(source_path, content)
        result = self.parser.parse(
            content,
            language_hint=language_hint_from_path(source_path),
        )
        if getattr(result, "partial", False):
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source_parser",
                    "reason": "partial",
                    "partial_results": True,
                    "source_hash": file_hash,
                    "backend": str(getattr(result, "parser_used", "unknown")),
                    "error_count": len(getattr(result, "errors", ()) or ()),
                    "capability_gaps": sorted(
                        str(item) for item in (getattr(result, "capability_gaps", ()) or ())
                    )[:_MAX_EVENT_DETAILS],
                    "truncation_reasons": sorted(
                        str(item) for item in (getattr(result, "truncation_reasons", ()) or ())
                    )[:_MAX_EVENT_DETAILS],
                },
            )
        if not (result.success and result.ast):
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source_parser",
                    "reason": "failed",
                    "partial_results": True,
                    "source_hash": file_hash,
                    "backend": str(getattr(result, "parser_used", "unknown")),
                    "error_count": len(getattr(result, "errors", ()) or ()),
                    "capability_gaps": sorted(
                        str(item) for item in (getattr(result, "capability_gaps", ()) or ())
                    )[:_MAX_EVENT_DETAILS],
                },
            )
            return []
        ir = build_cached_ir(
            self.ir_builder, result, source_path, file_hash,
            cache_access=ir_cache_access(
                self.parser, result, content, language_hint_from_path(source_path),
            ),
        )
        if getattr(ir, "partial", False):
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source_ir",
                    "reason": "partial",
                    "partial_results": True,
                    "source_hash": file_hash,
                    "error_count": len(getattr(ir, "errors", ()) or ()),
                    "errors": sorted(
                        str(item) for item in (getattr(ir, "errors", ()) or ())
                    )[:_MAX_EVENT_DETAILS],
                },
            )
        context = AnalysisContext(
            file_url=source_path,
            file_hash=file_hash,
            source_content=content,
            is_first_party=is_first_party,
        )
        findings = self.rule_engine.analyze(ir, context)
        if (
            semantic_sarg_sink is not None
            and context.semantic_sarg_materialization is not None
        ):
            semantic_sarg_sink.append(context.semantic_sarg_materialization)
        events = context.metadata.get("analysis_incomplete", [])
        if isinstance(events, list):
            for event in events:
                if not isinstance(event, dict):
                    continue
                virtual_event = dict(event)
                virtual_event.setdefault("source_hash", file_hash)
                virtual_event["virtual_source"] = True
                _append_virtual_source_event(incomplete_events, virtual_event)
        try:
            self._annotate_finding_metadata(None, ir, findings)
        except (Exception, AnalysisDeadlineReached) as e:  # best-effort; never drop the findings
            # The work deadline's finish instant stops the annotation like a failure does.
            logger.warning("virtual_source_annotate_error", source=source_path[:120], error=str(e))
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source_enrichment",
                    "reason": "failed",
                    "partial_results": True,
                    "source_hash": file_hash,
                    "exception_type": type(e).__name__,
                },
            )
        for f in findings:
            # Already in ORIGINAL coordinates -> do NOT run _apply_mappings on these.
            f.evidence.original_file_url = source_path
            f.metadata["virtual_source"] = True
        return findings

    @_measure_virtual_work
    def _analyze_virtual_sources(
        self,
        sourcemap: SourceMapInfo | None,
        is_first_party: bool,
        parent_findings: list[Finding] | None = None,
        *,
        incomplete_events: list[dict[str, Any]] | None = None,
        semantic_sarg_sink: list[SargMaterialization] | None = None,
        outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None = None,
        _work_complete: Callable[[], None] | None = None,
    ) -> list[Finding]:
        """DQ-P08: analyze each `sourcesContent` entry of a sourcemap as its OWN virtual source, so
        endpoints/secrets/sinks present only in the pre-minification original (tree-shaken/DCE'd
        code, unminified-only literals) are recovered instead of missed. Strictly additive and
        fail-safe: a virtual-source failure never loses the parent asset's real findings and emits
        structured incompleteness telemetry (INV-01/INV-02). Semantically identical findings retain
        one canonical result while generated and original locations are unioned in deterministic
        ``source_occurrences`` metadata.

        ``outcomes`` (R4-04) holds sources that their own work items already analyzed, by
        `virtual_source_key`: each is merged in its place exactly as if analyzed here, a failed one
        is disclosed as that source's failure and one whose window ended as a deadline skip. No
        deadline stops merging an outcome; a source without one is analyzed here as before."""
        if not sourcemap:
            if _work_complete is not None:
                _work_complete()
            return []
        try:
            sources = SourceMapResolver().get_original_sources(sourcemap)
        except Exception as e:
            logger.warning("virtual_source_extract_error", error=str(e))
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source_sourcemap",
                    "reason": "source_extraction_failed",
                    "partial_results": True,
                    "exception_type": type(e).__name__,
                },
            )
            return []
        if not sources:
            if _work_complete is not None:
                _work_complete()
            return []

        def _key(f: Finding) -> tuple:
            # Include the HTTP method so a source-only hidden verb (e.g. a tree-shaken DELETE on a
            # path that also has a GET) is recovered, matching the endpoint detector's (method,url)
            # preservation, while identical string-literal secrets/urls still dedupe vs the bundle.
            verdict = f.metadata.get("confirmed") if f.value_type == "taint_flow" else None
            return (f.rule_id, f.value_type, f.extracted_value, f.metadata.get("method"), verdict)

        def _occurrence(f: Finding) -> dict[str, Any]:
            evidence = f.evidence
            return {
                "kind": "virtual_source" if f.metadata.get("virtual_source") else "generated",
                "file_url": evidence.file_url,
                "file_hash": evidence.file_hash,
                "line": evidence.line,
                "column": evidence.column,
                "end_line": evidence.end_line,
                "end_column": evidence.end_column,
                "original_file_url": evidence.original_file_url,
                "original_line": evidence.original_line,
                "original_column": evidence.original_column,
            }

        def _occurrence_key(item: dict[str, Any]) -> str:
            return json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)

        def _merge_occurrences(canonical: Finding, additions: dict[str, dict[str, Any]]) -> bool:
            existing = canonical.metadata.get("source_occurrences")
            retained = {
                _occurrence_key(item): item for item in existing if isinstance(item, dict)
            } if isinstance(existing, list) else {}
            if not retained:
                first = _occurrence(canonical)
                retained[_occurrence_key(first)] = first
            previous = canonical.metadata.get("source_occurrences_total")
            total = max(previous, len(retained)) if type(previous) is int else len(retained)
            # Each source path/content identity is visited once. Deduplicate its positions as a
            # batch, then count new positions before trimming the deterministic display sample.
            total += len(additions.keys() - retained.keys())
            retained.update(additions)
            canonical.metadata["source_occurrences_total"] = total
            canonical.metadata["source_occurrences"] = [
                retained[key] for key in sorted(retained)[:_MAX_SOURCE_OCCURRENCES]
            ]
            if total > _MAX_SOURCE_OCCURRENCES:
                canonical.metadata["source_occurrences_truncated"] = True
                _append_virtual_source_event(
                    incomplete_events,
                    {
                        "component": "virtual_source_provenance",
                        "reason": "occurrence_cap",
                        "partial_results": True,
                        "source_hash": canonical.evidence.file_hash,
                        "occurrence_count": total,
                        "occurrence_cap": _MAX_SOURCE_OCCURRENCES,
                    },
                )
                return True
            return False

        canonical_by_key: dict[tuple, Finding] = {}
        for f in parent_findings or []:
            canonical_by_key.setdefault(_key(f), f)
        out: list[Finding] = []
        unbounded = self.analysis_unbounded(is_first_party)
        source_cap, byte_cap = virtual_source_limits(unbounded)
        eligible = _eligible_virtual_sources(sources, unbounded=unbounded)
        analyzed_count = 0
        analyzed_bytes = 0
        skipped_count = 0
        deadline_skipped = 0
        inline_deadline = False
        collector = current_collector()
        work_complete = True
        for source_path, content, source_key in eligible:
            content_bytes = len(content.encode("utf-8", "surrogatepass"))
            if collector is not None:
                collector.work("virtual_source", "admitted", bytes_count=content_bytes)
            if (
                analyzed_count >= source_cap
                or analyzed_bytes + content_bytes > byte_cap
            ):
                skipped_count += 1
                if collector is not None:
                    collector.work("virtual_source", "not_started", bytes_count=content_bytes)
                    collector.incomplete("component_incomplete")
                continue
            outcome = outcomes.get(source_key) if outcomes is not None else None
            if outcome is None and (inline_deadline or soft_deadline_passed()):
                # Past the work deadline's soft instant no virtual source starts; the sources
                # left are counted in one aggregated event (coverage loss).
                inline_deadline = True
                deadline_skipped += 1
                if collector is not None:
                    collector.work("virtual_source", "not_started", bytes_count=content_bytes)
                    collector.incomplete("component_incomplete")
                continue
            analyzed_count += 1
            analyzed_bytes += content_bytes
            if outcome is not None and outcome.status == "deadline":
                # Its own work item's window ended first: disclosed like a source a deadline left
                # unstarted, in the same aggregated event.
                deadline_skipped += 1
                if collector is not None:
                    collector.work("virtual_source", "not_started", bytes_count=content_bytes)
                    collector.incomplete("component_incomplete")
                continue
            # Observe attempted events before dedup/capping, without changing the native list.
            partial_observation = [False] if collector is not None else None
            observation_token = (
                _virtual_source_partial_observation.set(partial_observation)
                if collector is not None else None
            )
            try:
                analysis_kwargs: dict[str, Any] = {}
                if incomplete_events is not None:
                    analysis_kwargs["incomplete_events"] = incomplete_events
                if semantic_sarg_sink is not None:
                    analysis_kwargs["semantic_sarg_sink"] = semantic_sarg_sink
                events_before = len(incomplete_events) if incomplete_events is not None else None
                if outcome is None:
                    with measured_span("virtual_source"):
                        found = self._analyze_one_virtual_source(
                            source_path,
                            content,
                            is_first_party,
                            **analysis_kwargs,
                        )
                elif outcome.status == "failed":
                    raise _VirtualSourceItemFailed(outcome.exception_type)
                else:
                    # Its events in their order (each source's own list deduplicates exactly as
                    # this shared one), its materializations, then its findings below.
                    for event in outcome.events:
                        _append_virtual_source_event(incomplete_events, dict(event))
                    if semantic_sarg_sink is not None:
                        semantic_sarg_sink.extend(outcome.sarg)
                    found = list(outcome.findings)
            except Exception as e:
                if collector is not None:
                    collector.work("virtual_source", "failed", bytes_count=content_bytes)
                    collector.incomplete("component_incomplete")
                logger.warning(
                    "virtual_source_analyze_error", source=source_path[:120], error=str(e)
                )
                _append_virtual_source_event(
                    incomplete_events,
                    {
                        "component": "virtual_source_analysis",
                        "reason": "failed",
                        "partial_results": True,
                        "source_hash": _virtual_source_hash(source_path, content),
                        "exception_type": (
                            e.exception_type if isinstance(e, _VirtualSourceItemFailed)
                            else type(e).__name__
                        ),
                    },
                )
                continue
            except BaseException as error:
                if collector is not None:
                    try:
                        status = (
                            "cancelled"
                            if isinstance(error, (CancelledError, KeyboardInterrupt))
                            else "failed"
                        )
                        collector.work("virtual_source", status, bytes_count=content_bytes)
                        collector.incomplete("component_incomplete")
                    except BaseException:
                        try:
                            collector.invalidate("incomplete_instrumentation")
                        except BaseException:
                            pass
                raise
            finally:
                if observation_token is not None:
                    _virtual_source_partial_observation.reset(observation_token)
            provenance_partial = False
            try:
                locations: dict[tuple, dict[str, dict[str, Any]]] = {}
                for f in found:
                    key = _key(f)
                    if key not in canonical_by_key:
                        canonical_by_key[key] = f
                        out.append(f)
                    location = _occurrence(f)
                    locations.setdefault(key, {})[_occurrence_key(location)] = location
                for key, additions in locations.items():
                    provenance_partial = _merge_occurrences(canonical_by_key[key], additions) or provenance_partial
            except BaseException as error:
                if collector is not None:
                    try:
                        status = (
                            "cancelled"
                            if isinstance(error, (CancelledError, KeyboardInterrupt))
                            else "failed"
                        )
                        collector.work("virtual_source", status, bytes_count=content_bytes)
                        collector.incomplete("component_incomplete")
                    except BaseException:
                        try:
                            collector.invalidate("incomplete_instrumentation")
                        except BaseException:
                            pass
                raise
            if collector is not None:
                if incomplete_events is None:
                    collector.invalidate("incomplete_instrumentation")
                    work_complete = False
                else:
                    assert events_before is not None
                    partial = provenance_partial or (
                        partial_observation is not None and partial_observation[0]
                    ) or bool(status_events(incomplete_events[events_before:]))
                    status = "partial" if partial else "completed"
                    collector.work("virtual_source", status, bytes_count=content_bytes)
                    if partial:
                        collector.incomplete("component_incomplete")
        if skipped_count:
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source_analysis",
                    "reason": "budget_exceeded",
                    "partial_results": True,
                    "source_count": len(eligible),
                    "analyzed_count": analyzed_count,
                    "skipped_count": skipped_count,
                    "source_cap": source_cap,
                    "byte_cap": byte_cap,
                    "analyzed_bytes": analyzed_bytes,
                },
            )
        if deadline_skipped:
            _append_virtual_source_event(
                incomplete_events,
                {
                    "component": "virtual_source",
                    "reason": ANALYSIS_DEADLINE_REASON,
                    "skipped_sources": deadline_skipped,
                    "partial_results": True,
                },
            )
        if work_complete and _work_complete is not None:
            _work_complete()
        return out

    @_measure_standalone_work
    def analyze_asset_standalone(
        self,
        asset: JSAsset,
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
        incomplete_events: list[dict[str, Any]] | None = None,
        *,
        secret_suppression_canary: SecretSuppressionCanaryRequestV1 | None = None,
        canary_report_id: str | None = None,
        canary_report_revision: str | None = None,
        canary_telemetry_sink: dict[str, object] | None = None,
        semantic_sarg_sink: list[SargMaterialization] | None = None,
        virtual_source_outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None = None,
    ) -> list[Finding]:
        """Full per-asset analysis (parse -> IR -> rules -> annotate -> map) with no I/O.

        Used by parallel workers: the worker parses the asset's content locally so only the
        small findings list crosses the process boundary (never the large AST). Reuses the
        exact serial engine + annotation logic, so findings are byte-identical. Sets
        asset.parse_success / parse_errors / ast_hash (read back by the caller).
        """
        content = decode_js_bytes(asset.content, encoding=asset_text_encoding(asset))
        with measured_span("parse"):
            result = self.parser.parse(content, language_hint=asset.language_hint)
        asset.parse_success = result.success
        asset.parser_used = result.parser_used
        asset.parse_errors = list(result.errors)
        virtual_events = incomplete_events if incomplete_events is not None else []
        initial_event_count = len(virtual_events)
        if not (result.success and result.ast):
            virtual_kwargs: dict[str, Any] = {}
            if semantic_sarg_sink is not None:
                virtual_kwargs["semantic_sarg_sink"] = semantic_sarg_sink
            if virtual_source_outcomes is not None:
                virtual_kwargs["outcomes"] = virtual_source_outcomes
            findings = self._analyze_virtual_sources(
                sourcemap,
                asset.is_first_party,
                incomplete_events=virtual_events,
                **virtual_kwargs,
            )
            self._absolutize_request_urls(
                findings, self.execution_pages(asset, asset.url), asset.url, virtual_events,
            )
            for event in virtual_events[initial_event_count:]:
                summary = _virtual_event_summary(event)
                if summary and summary not in asset.parse_errors:
                    asset.parse_errors.append(summary)
            return findings
        with measured_span("ast_serialize"):
            asset.ast_hash = ast_json_sha256(result.ast)[:16]
        with measured_span("ir"):
            ir = build_cached_ir(
                self.ir_builder, result, asset.url, asset.content_hash,
                cache_access=ir_cache_access(self.parser, result, content, asset.language_hint),
            )
        # Surface IR-level truncation (AST depth / unique-identifier caps) so an INCOMPLETE
        # analysis is not reported as a clean parse with 0 findings (DQ-C04). Parse itself
        # succeeded, so parse_success stays True; the cap note rides the existing parse_errors
        # plumbing into the report.
        if getattr(ir, "partial", False) and ir.errors:
            asset.parse_errors = list(asset.parse_errors or []) + list(ir.errors)
        context = AnalysisContext(
            file_url=asset.url,
            file_hash=asset.content_hash,
            source_content=content,
            is_first_party=asset.is_first_party,
            secret_suppression_canary=secret_suppression_canary,
            canary_report_id=canary_report_id,
            canary_report_revision=canary_report_revision,
        )
        context.metadata[SOURCE_ALIAS_URLS_METADATA_KEY] = source_alias_urls(
            asset.url, (item.url for item in asset.provenance)
        )
        with analysis_lease(ir, context, self.rule_engine.rules):
            with measured_span("rules"):
                findings = self.rule_engine.analyze(ir, context)
            if (
                semantic_sarg_sink is not None
                and context.semantic_sarg_materialization is not None
            ):
                semantic_sarg_sink.append(context.semantic_sarg_materialization)
            canary_telemetry = context.metadata.get("secret_suppression_canary_v1")
            if canary_telemetry_sink is not None and isinstance(canary_telemetry, dict):
                # The canary contract exposes aggregate, raw-free counters only. Keep the ephemeral
                # request and its proof/key material out of findings, assets, and report payloads.
                canary_telemetry_sink.update(canary_telemetry)
            events = context.metadata.get("analysis_incomplete", [])
            if incomplete_events is not None and isinstance(events, list):
                incomplete_events.extend(dict(event) for event in events if isinstance(event, dict))
            # Secure findings BEFORE enrichment: a failure annotating metadata or
            # applying line maps must degrade metadata, never discard the findings
            # already extracted for this asset (previously it dropped all of them).
            try:
                with measured_span("annotate"):
                    self._annotate_finding_metadata(asset, ir, findings)
                with measured_span("map"):
                    self._apply_mappings(findings, line_mapper, sourcemap)
            except AnalysisDeadlineReached:
                # The work deadline's finish instant stopped the file-level annotation: the findings
                # are kept without it, as after a failed enrichment, and are still mapped.
                _append_unique_analysis_event(virtual_events, _asset_enrichment_event())
                self._apply_mappings_after_deadline(findings, line_mapper, sourcemap, asset.url)
            except Exception as e:
                logger.warning(
                    "finding_enrichment_error",
                    url=asset.url[:120],
                    exception_type=type(e).__name__,
                )
                _append_unique_analysis_event(virtual_events, _asset_enrichment_event())
            cross_module = self._recorded_cross_module_summary(
                asset, ir, context, findings, line_mapper, sourcemap, virtual_events
            )
            module_exports = self.module_export_summary(
                asset, ir, context, virtual_events, findings, line_mapper,
            )
            # DQ-P08: also analyze the sourcemap's sourcesContent as virtual sources (appended AFTER
            # mapping the real findings, since these are already in original coords). Deduped vs the
            # bundle findings above so shared string literals are not double-reported.
            virtual_kwargs = {}
            if semantic_sarg_sink is not None:
                virtual_kwargs["semantic_sarg_sink"] = semantic_sarg_sink
            if virtual_source_outcomes is not None:
                virtual_kwargs["outcomes"] = virtual_source_outcomes
            findings.extend(
                self._analyze_virtual_sources(
                    sourcemap,
                    asset.is_first_party,
                    findings,
                    incomplete_events=virtual_events,
                    **virtual_kwargs,
                )
            )
            self._absolutize_request_urls(
                findings, self.execution_pages(asset, asset.url), asset.url, virtual_events,
            )
            if getattr(ir, "partial", False):
                _append_unique_analysis_event(virtual_events, _ir_incomplete_event())
            for event in virtual_events[initial_event_count:]:
                summary = _virtual_event_summary(event)
                if summary and summary not in asset.parse_errors:
                    asset.parse_errors.append(summary)
            for error in getattr(ir, "errors", ()) or ():
                if error not in asset.parse_errors:
                    asset.parse_errors.append(error)
            technology = self.technology_summary(asset, content, ir, findings, sourcemap)
            return self._with_cross_module_summary(findings, cross_module, module_exports, technology)

    @staticmethod
    def technology_summary(
        asset: JSAsset, content: str, ir: IntermediateRepresentation, findings: Sequence[Finding],
        sourcemap: SourceMapInfo | None,
    ) -> dict[str, Any] | None:
        """What a first-party script shows of its page's software; a failure costs only this."""
        if not asset.is_first_party:
            return None
        from bundleInspector.core.server_info.script_facts import technology_summary

        try:
            return technology_summary(content, ir, findings, sourcemap)
        except (Exception, AnalysisDeadlineReached) as error:
            logger.warning(
                "technology_summary_error", url=asset.url[:120], exception_type=type(error).__name__)
            return None

    def analyze_prebuilt_ir(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        line_mapper: LineMapper | None = None,
        sourcemap: SourceMapInfo | None = None,
        virtual_source_outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None = None,
    ) -> list[Finding]:
        """Run rules + annotation + line/source mapping on an ALREADY-parsed IR.

        The local `analyze` command parses in a separate stage and then analyzes the
        resulting IRs; this is the shared analysis body it delegates to, so local, serial,
        and parallel paths all use one implementation (no drift). asset is None because
        local files carry no network load-context. Enrichment failures degrade metadata
        but never discard findings.
        """
        with analysis_lease(ir, context, self.rule_engine.rules):
            return self._analyze_prebuilt_ir(ir, context, line_mapper, sourcemap, virtual_source_outcomes)

    def _analyze_prebuilt_ir(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
        virtual_source_outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None,
    ) -> list[Finding]:
        with measured_span("rules"):
            findings = self.rule_engine.analyze(ir, context)
        try:
            with measured_span("annotate"):
                # Location URLs (F-03) are described by the rule engine's location lane; their
                # absolute URLs in the `--base-url` page come from `_absolutize_request_urls`.
                self._annotate_finding_metadata(None, ir, findings)
            with measured_span("map"):
                self._apply_mappings(findings, line_mapper, sourcemap)
        except (Exception, AnalysisDeadlineReached) as e:
            deadline = isinstance(e, AnalysisDeadlineReached)
            if not deadline:
                logger.warning(
                    "finding_enrichment_error",
                    url=context.file_url[:120],
                    exception_type=type(e).__name__,
                )
            events = context.metadata.get("analysis_incomplete")
            if not isinstance(events, list):
                events = []
                context.metadata["analysis_incomplete"] = events
            _append_unique_analysis_event(events, _asset_enrichment_event())
            if deadline:
                # The finish instant stopped the annotation; the findings are still mapped.
                self._apply_mappings_after_deadline(
                    findings, line_mapper, sourcemap, context.file_url
                )
        summary_events: list[dict[str, Any]] = []
        cross_module = self._recorded_cross_module_summary(
            None, ir, context, findings, line_mapper, sourcemap, summary_events
        )
        module_exports = self.module_export_summary(
            None, ir, context, summary_events, findings, line_mapper,
        )
        if summary_events:
            events = context.metadata.setdefault("analysis_incomplete", [])
            if isinstance(events, list):
                for event in summary_events:
                    _append_unique_analysis_event(events, event)
        # DQ-P08: analyze sourcesContent virtual sources (no-op for local files, which carry no
        # sourcemap). Deduped vs the findings above.
        virtual_events: list[dict[str, Any]] = []
        findings.extend(
            self._analyze_virtual_sources(
                sourcemap,
                context.is_first_party,
                findings,
                incomplete_events=virtual_events,
                outcomes=virtual_source_outcomes,
            )
        )
        self._absolutize_request_urls(
            findings, self.execution_pages(None, context.file_url), context.file_url, virtual_events,
        )
        if virtual_events:
            events = context.metadata.setdefault("analysis_incomplete", [])
            if isinstance(events, list):
                for event in virtual_events:
                    _append_unique_analysis_event(events, event)
        if getattr(ir, "partial", False):
            events = context.metadata.get("analysis_incomplete")
            if not isinstance(events, list):
                events = []
                context.metadata["analysis_incomplete"] = events
            _append_unique_analysis_event(events, _ir_incomplete_event())
        return self._with_cross_module_summary(findings, cross_module, module_exports)

    # ------------------------------------------------------------ cross-module summary

    @staticmethod
    def _with_cross_module_summary(
        findings: list[Finding],
        summary: dict[str, Any] | None,
        module_exports: dict[str, Any] | None = None,
        technology: dict[str, Any] | None = None,
    ) -> list[Finding]:
        if summary is None and module_exports is None and technology is None:
            return findings
        carried = AssetFindings(findings)
        carried.cross_module_summary = summary
        carried.module_export_summary = module_exports
        carried.technology_summary = technology
        return carried

    def module_export_summary(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        incomplete_events: list[dict[str, Any]],
        findings: Sequence[Finding] = (),
        line_mapper: LineMapper | None = None,
    ) -> dict[str, Any] | None:
        """The file's link summary: bundler module exports and unresolved references (F02-5).

        The file's member-path summary (F-03 §9.1 item 4, ``location_urls.member_path_summary``)
        rides along under ``MEMBER_PATH_SUMMARY_KEY`` when the file ran as a script in a page
        (``member_path_pages``); ``findings`` are the file's own findings, whose unresolved
        requests it records. The same summary carries both through workers and checkpoints.
        Its positions are those of the delivered file (``line_mapper``).

        None when endpoint detection is off or the file has nothing to link. A failure never
        touches the findings: it is disclosed as an event.
        """
        # The rule engine's category normalization: " Endpoint " enables the endpoint detector.
        if not any(
            isinstance(category, str) and category.strip().lower() == "endpoint"
            for category in self.rule_engine.config.enabled_categories
        ):
            return None
        from bundleInspector.rules.location_urls import MEMBER_PATH_SUMMARY_KEY
        from bundleInspector.rules.module_exports import SUMMARY_VERSION, module_export_summary

        initiators = (
            [asset.initiator, *(item.initiator for item in asset.provenance)] if asset is not None else []
        )
        summary: dict[str, Any] | None
        try:
            summary = module_export_summary(ir, context, initiators=initiators)
        except (Exception, AnalysisDeadlineReached) as error:
            logger.warning(
                "module_export_summary_error",
                url=context.file_url[:120],
                exception_type=type(error).__name__,
            )
            _append_unique_analysis_event(incomplete_events, _module_export_summary_event())
            summary = None
        member_paths = self._member_path_summary(asset, ir, context, findings, incomplete_events)
        if summary is None:
            if member_paths is None:
                return None
            summary = {"version": SUMMARY_VERSION, "file_url": context.file_url, "file_hash": context.file_hash}
        if member_paths is not None:
            summary[MEMBER_PATH_SUMMARY_KEY] = member_paths
        if line_mapper is not None:
            deliver_summary_positions(summary, member_paths, line_mapper)
        return summary

    def member_path_pages(self, asset: JSAsset | None, file_url: str) -> tuple[ExecutionPage, ...]:
        """The pages whose global namespace the file shares (F-03 §9.1 item 4).

        A collected script shares the namespace of each document that loaded it (its
        ``load_context``, basis ``page_relative`` with ``high`` confidence); a page known only as
        an initiator, or a worker's own scope, is not one. A local file shares the one page
        ``analyze --base-url`` names; without it a local file has none.
        """
        return tuple(
            page for page in self.execution_pages(asset, file_url)
            if page.basis == "user_base_url" or (page.basis == "page_relative" and page.confidence == "high")
        )

    def _member_path_summary(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        findings: Sequence[Finding],
        incomplete_events: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        pages = [execution_page_json(page) for page in self.member_path_pages(asset, context.file_url)]
        if not pages:
            return None
        from bundleInspector.rules.location_urls import (
            MEMBER_PATH_SUMMARY_VERSION,
            member_path_summary,
        )

        try:
            summary, events = member_path_summary(ir, context, self.rule_engine, findings, pages=pages)
        except (Exception, AnalysisDeadlineReached) as error:
            logger.warning(
                "member_path_summary_error",
                url=context.file_url[:120],
                exception_type=type(error).__name__,
            )
            _append_unique_analysis_event(incomplete_events, _member_path_summary_event())
            # What the file writes is unknown: no read on its pages resolves.
            return {"version": MEMBER_PATH_SUMMARY_VERSION, "pages": pages, "truncated": True}
        for event in events:
            _append_unique_analysis_event(incomplete_events, event)
        return summary

    def _recorded_cross_module_summary(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        findings: list[Finding],
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
        incomplete_events: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        """Summary for the facts the taint rule recorded while this file was analyzed.

        `findings` are the file's own findings (read only). A failure here never touches them:
        it is disclosed as an event, like a failed metadata enrichment.
        """
        from bundleInspector.rules.detectors.taint import MODULE_FACTS_METADATA_KEY

        facts = context.metadata.get(MODULE_FACTS_METADATA_KEY)
        if not isinstance(facts, dict):
            return None
        try:
            return self._build_cross_module_summary(
                asset, ir, context, facts, findings, line_mapper, sourcemap
            )
        except (Exception, AnalysisDeadlineReached) as error:
            # Also the work deadline's finish instant, met while locating the facts.
            logger.warning(
                "cross_module_summary_error",
                url=context.file_url[:120],
                exception_type=type(error).__name__,
            )
            _append_unique_analysis_event(incomplete_events, _cross_module_summary_event())
            return None

    def _build_cross_module_summary(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        facts: dict[str, Any],
        findings: list[Finding],
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
    ) -> dict[str, Any]:
        """The taint rule's cross-module facts of one file, located like its findings.

        Each fact position gets the evidence a finding at that position would get (snippet,
        line/source-map mapping, file annotations), through the same code that enriches findings,
        so a flow linked later is indistinguishable from one found inside the file. Each sink also
        records whether one of the file's own findings already reports it (a sink indicator on
        its line): a link that cannot be followed then loses no reported site. The result is plain
        JSON data: it crosses process boundaries and is kept in checkpoints.
        """
        exports = [record for record in facts.get("exports") or () if isinstance(record, dict)]
        sinks = [record for record in facts.get("import_sinks") or () if isinstance(record, dict)]
        source_anchors = [
            self._cross_module_anchor(context, record["source_line"], record["source_column"])
            for record in exports
        ]
        sink_anchors = [
            self._cross_module_anchor(context, record["sink_line"], record["sink_column"])
            for record in sinks
        ]
        self._annotate_finding_metadata(asset, ir, sink_anchors)
        self._apply_mappings([*source_anchors, *sink_anchors], line_mapper, sourcemap)
        indicator_lines = {
            finding.evidence.line
            for finding in findings
            if finding.category == Category.SINK and finding.value_type != "taint_flow"
        }
        summary: dict[str, Any] = {
            "version": facts.get("version"),
            "file_url": context.file_url,
            "file_hash": context.file_hash,
            "is_first_party": bool(context.is_first_party),
        }
        if exports:
            summary["exports"] = [
                {
                    **record,
                    "original_file_url": anchor.evidence.original_file_url,
                    "original_line": anchor.evidence.original_line,
                    "original_column": anchor.evidence.original_column,
                }
                for record, anchor in zip(exports, source_anchors, strict=True)
            ]
            if facts.get("relative_imports"):
                summary["relative_imports"] = list(facts["relative_imports"])
        if sinks:
            located = []
            file_metadata: dict[str, Any] = {}
            for record, anchor in zip(sinks, sink_anchors, strict=True):
                dumped = anchor.model_dump(mode="json", include={"evidence", "metadata"})
                metadata = dumped["metadata"]
                for key in _FILE_METADATA_KEYS:
                    if key in metadata:
                        file_metadata.setdefault(key, metadata.pop(key))
                located.append(
                    {
                        **record,
                        "sink_surfaced": record["sink_line"] in indicator_lines,
                        "evidence": dumped["evidence"],
                        "metadata": metadata,
                    }
                )
            summary["import_sinks"] = located
            summary["file_metadata"] = file_metadata
        if facts.get("indirect_exports"):
            summary["indirect_exports"] = list(facts["indirect_exports"])
        if facts.get("export_all"):
            summary["export_all"] = True
        return summary

    @staticmethod
    def _cross_module_anchor(context: AnalysisContext, line: int, column: int) -> Finding:
        """A finding-shaped position holder with the evidence `BaseRule.to_finding` builds."""
        snippet, snippet_lines = context.get_snippet(line, column=column)
        return Finding(
            rule_id="taint-flow-detector",
            category=Category.SINK,
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            title="cross-module position",
            evidence=Evidence(
                file_url=context.file_url,
                file_hash=context.file_hash,
                line=line,
                column=column,
                snippet=snippet,
                snippet_lines=snippet_lines,
                snippet_column_offset=context.snippet_column_offset(line, column),
                snippet_column_utf16=context.snippet_uses_utf16(line, column),
            ),
            extracted_value="",
            value_type="taint_flow",
        )

    def _apply_mappings_after_deadline(
        self,
        findings: list[Finding],
        line_mapper: LineMapper | None,
        sourcemap: SourceMapInfo | None,
        url: str,
    ) -> None:
        """Line/source mapping after the finish instant stopped the annotation (linear, cheap)."""
        try:
            with measured_span("map"):
                self._apply_mappings(findings, line_mapper, sourcemap)
        except Exception as error:
            logger.warning(
                "finding_enrichment_error",
                url=url[:120],
                exception_type=type(error).__name__,
            )

    def _annotate_finding_metadata(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
        findings: list[Finding],
    ) -> None:
        """Attach IR and runtime context metadata used by correlators/reporters.

        Nothing is published unless the file-level metadata is complete: a RecursionError while
        computing it, and the work deadline's finish instant (AnalysisDeadlineReached), reach the
        shared analysis boundary, which preserves the findings and emits the explicit
        `asset_enrichment` incomplete event.
        """
        if not findings:
            return
        metadata = self._file_metadata(asset, ir)
        function_defs = metadata.function_defs
        # One object per file, like the other values: the journal stores what findings share once.
        call_names = metadata.call_names[:50]
        for finding in findings:
            # A decoded carrier only establishes its own static contents and its
            # source position. The parent program's imports/calls are a different context.
            if "decoded_payload" in finding.metadata:
                continue
            finding.metadata.setdefault("imports", metadata.imports)
            finding.metadata.setdefault("dynamic_imports", metadata.dynamic_imports)
            finding.metadata.setdefault("import_bindings", metadata.import_bindings)
            finding.metadata.setdefault("re_export_bindings", metadata.re_export_bindings)
            finding.metadata.setdefault("exports", metadata.exports)
            finding.metadata.setdefault("export_scopes", metadata.export_scopes)
            finding.metadata.setdefault("default_object_exports", metadata.default_object_exports)
            finding.metadata.setdefault("named_object_exports", metadata.named_object_exports)
            finding.metadata.setdefault("call_names", call_names)
            finding.metadata.setdefault("scoped_calls", metadata.scoped_calls)
            finding.metadata.setdefault("call_graph", metadata.call_graph)
            finding.metadata.setdefault("scope_parents", metadata.scope_parents)
            finding.metadata.setdefault(
                "enclosing_scope",
                self._find_enclosing_scope(finding.evidence.line, function_defs),
            )
            if asset is not None and asset.load_context:
                finding.metadata.setdefault("load_context", asset.load_context)
            if asset is not None and asset.initiator:
                finding.metadata.setdefault("initiator", asset.initiator)

    def _file_metadata(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
    ) -> _FileMetadata:
        """The file-level metadata of `ir`, computed once per IR (FIX-T D9-P2).

        The findings of an asset and the positions of its cross-module summary are annotated from
        the same IR; the second annotation reuses the first computation instead of repeating it.
        Only a completed computation is remembered, and only weakly: the memo is dropped with its
        IR, and a failed computation is simply attempted again, as before.
        """
        memo = self._file_metadata_memo
        if memo is not None and memo[0]() is ir:
            return memo[1]
        metadata = self._compute_file_metadata(asset, ir)
        try:
            reference = weakref.ref(ir, _file_metadata_release(weakref.ref(self)))
        except TypeError:
            return metadata
        self._file_metadata_memo = (reference, metadata)
        return metadata

    def _compute_file_metadata(
        self,
        asset: JSAsset | None,
        ir: IntermediateRepresentation,
    ) -> _FileMetadata:
        # One export-scope index per IR: the builders share their scope maps and AST walks.
        index = ExportScopeIndex(ir)
        try:
            commonjs_require_bindings = build_commonjs_require_bindings(ir, index=index)
            commonjs_require_sources = [
                str(binding.get("source") or "").strip()
                for binding in commonjs_require_bindings
                if str(binding.get("source") or "").strip()
            ]
            commonjs_re_export_bindings = build_commonjs_re_export_bindings(ir, index=index)
            re_export_bindings = [
                *build_re_export_bindings(ir),
                *commonjs_re_export_bindings,
            ]
            re_export_sources = [
                str(binding.get("source") or "").strip()
                for binding in re_export_bindings
                if str(binding.get("source") or "").strip()
            ]
            imports = list(
                dict.fromkeys(
                    [
                        *[imp.source for imp in ir.imports if imp.source],
                        *commonjs_require_sources,
                        *re_export_sources,
                    ]
                )
            )
            dynamic_imports = [imp.source for imp in ir.imports if imp.is_dynamic and imp.source]
            import_bindings = [
                *self._build_import_bindings(ir),
                *commonjs_require_bindings,
            ]
            function_defs = ir.function_defs
            scope_parents = self._build_scope_parent_map(function_defs)
            if ir.raw_ast:
                seen_binding_keys = {
                    self._import_binding_key(binding) for binding in import_bindings
                }
                for _ in range(4):
                    alias_bindings = self._collect_import_alias_bindings(
                        ir.raw_ast,
                        import_bindings,
                        scope_parents,
                    )
                    fresh_bindings = [
                        binding
                        for binding in alias_bindings
                        if self._import_binding_key(binding) not in seen_binding_keys
                    ]
                    if not fresh_bindings:
                        break
                    import_bindings.extend(fresh_bindings)
                    seen_binding_keys.update(
                        self._import_binding_key(binding) for binding in fresh_bindings
                    )
            commonjs_exports, commonjs_export_scopes = build_commonjs_export_metadata(
                ir, index=index
            )
            default_object_exports = list(
                dict.fromkeys(
                    [
                        *build_default_object_export_members(ir, index=index),
                        *build_commonjs_default_object_export_members(ir, index=index),
                    ]
                )
            )
            named_object_exports = self._merge_named_object_exports(
                build_named_object_export_members(ir, index=index),
                build_commonjs_named_object_export_members(ir, index=index),
            )
            exports = list(
                dict.fromkeys(
                    [
                        *[exp.name for exp in ir.exports if exp.name],
                        *commonjs_exports,
                    ]
                )
            )
            export_scopes = self._merge_export_scopes(
                build_export_scope_map(ir, index=index),
                commonjs_export_scopes,
            )
            call_names = [
                call.full_name or call.name
                for call in ir.function_calls
                if (call.full_name or call.name)
            ]
            scoped_calls = self._build_scoped_calls(ir)
            call_graph = ir.call_graph
        except RecursionError:
            logger.debug(
                "annotation_recursion_degraded", url=(getattr(asset, "url", "") or "")[:120]
            )
            raise
        return _FileMetadata(
            imports=imports,
            dynamic_imports=dynamic_imports,
            import_bindings=import_bindings,
            re_export_bindings=re_export_bindings,
            exports=exports,
            export_scopes=export_scopes,
            default_object_exports=default_object_exports,
            named_object_exports=named_object_exports,
            call_names=call_names,
            scoped_calls=scoped_calls,
            call_graph=call_graph,
            scope_parents=scope_parents,
            function_defs=function_defs,
        )

    def _merge_export_scopes(
        self,
        *scope_maps: dict[str, list[str]],
    ) -> dict[str, list[str]]:
        """Merge multiple export-scope maps without duplicates."""
        merged: dict[str, set[str]] = {}
        for scope_map in scope_maps:
            if not isinstance(scope_map, dict):
                continue
            for export_name, scopes in scope_map.items():
                if not isinstance(export_name, str):
                    continue
                merged.setdefault(export_name, set()).update(
                    scope for scope in scopes or [] if isinstance(scope, str) and scope
                )
        return {export_name: sorted(scopes) for export_name, scopes in merged.items() if scopes}

    def _merge_named_object_exports(
        self,
        *member_maps: dict[str, list[str]],
    ) -> dict[str, list[str]]:
        """Merge named object export member maps without duplicates."""
        merged: dict[str, set[str]] = {}
        for member_map in member_maps:
            if not isinstance(member_map, dict):
                continue
            for export_name, members in member_map.items():
                if not isinstance(export_name, str):
                    continue
                merged.setdefault(export_name, set()).update(
                    member for member in members or [] if isinstance(member, str) and member
                )
        return {export_name: sorted(members) for export_name, members in merged.items() if members}

    def _build_import_bindings(
        self,
        ir: IntermediateRepresentation,
    ) -> list[dict[str, Any]]:
        """Expand IR import declarations into structured import bindings."""
        bindings: list[dict[str, Any]] = []
        for import_decl in ir.imports:
            if not import_decl.source:
                continue
            for specifier in import_decl.specifiers:
                binding = self._parse_import_specifier(import_decl.source, specifier)
                if binding:
                    bindings.append(binding)
        if ir.raw_ast:
            bindings.extend(self._collect_dynamic_import_bindings(ir.raw_ast))
        return bindings

    def _parse_import_specifier(self, source: str, specifier: str) -> dict[str, Any] | None:
        """Parse a serialized import specifier into a structured binding."""
        value = (specifier or "").strip()
        if not value:
            return None
        if value.startswith("default as "):
            return {
                "source": source,
                "imported": "default",
                "local": value[len("default as ") :],
                "kind": "default",
                "scope": "global",
                "is_dynamic": False,
            }
        if value.startswith("* as "):
            return {
                "source": source,
                "imported": "*",
                "local": value[len("* as ") :],
                "kind": "namespace",
                "scope": "global",
                "is_dynamic": False,
            }
        if " as " in value:
            imported, local = value.split(" as ", 1)
            return {
                "source": source,
                "imported": imported.strip(),
                "local": local.strip(),
                "kind": "named",
                "scope": "global",
                "is_dynamic": False,
            }
        return {
            "source": source,
            "imported": value,
            "local": value,
            "kind": "named",
            "scope": "global",
            "is_dynamic": False,
        }

    def _collect_dynamic_import_bindings(
        self,
        node: Any,
        scope: str = "global",
    ) -> list[dict[str, Any]]:
        """Extract practical dynamic-import bindings from raw AST."""
        bindings: list[dict[str, Any]] = []
        if not isinstance(node, dict):
            return bindings

        node_type = node.get("type", "")
        if node_type in {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}:
            function_scope = self._derive_dynamic_scope_name(node)
            for param in node.get("params", []):
                bindings.extend(self._collect_dynamic_import_bindings(param, function_scope))
            body = node.get("body")
            if body:
                bindings.extend(self._collect_dynamic_import_bindings(body, function_scope))
            return bindings

        if node_type == "VariableDeclarator":
            bindings.extend(
                self._extract_dynamic_import_binding_targets(
                    node.get("id"),
                    node.get("init"),
                    scope,
                )
            )
        elif node_type == "AssignmentExpression" and node.get("operator") == "=":
            bindings.extend(
                self._extract_dynamic_import_binding_targets(
                    node.get("left"),
                    node.get("right"),
                    scope,
                )
            )
        elif node_type == "CallExpression":
            bindings.extend(self._extract_dynamic_import_then_bindings(node))

        for key, value in node.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                bindings.extend(self._collect_dynamic_import_bindings(value, scope))
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        bindings.extend(self._collect_dynamic_import_bindings(item, scope))

        return bindings

    def _collect_import_alias_bindings(
        self,
        node: Any,
        existing_bindings: list[dict[str, Any]],
        scope_parents: dict[str, list[str]],
        scope: str = "global",
    ) -> list[dict[str, Any]]:
        """Extract practical local aliases of existing import bindings."""
        bindings: list[dict[str, Any]] = []
        if not isinstance(node, dict):
            return bindings
        visited = self._alias_walk_nodes + 1
        self._alias_walk_nodes = visited
        if not visited & _ALIAS_WALK_DEADLINE_MASK:
            deadline_checkpoint()

        node_type = node.get("type", "")
        if node_type in {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}:
            function_scope = self._derive_dynamic_scope_name(node)
            for param in node.get("params", []):
                bindings.extend(
                    self._collect_import_alias_bindings(
                        param,
                        existing_bindings,
                        scope_parents,
                        function_scope,
                    )
                )
            body = node.get("body")
            if body:
                bindings.extend(
                    self._collect_import_alias_bindings(
                        body,
                        existing_bindings,
                        scope_parents,
                        function_scope,
                    )
                )
            return bindings

        if node_type == "VariableDeclarator":
            bindings.extend(
                self._extract_import_alias_bindings(
                    node.get("id"),
                    node.get("init"),
                    existing_bindings,
                    scope_parents,
                    scope,
                )
            )
        elif node_type == "AssignmentExpression" and node.get("operator") == "=":
            bindings.extend(
                self._extract_import_alias_bindings(
                    node.get("left"),
                    node.get("right"),
                    existing_bindings,
                    scope_parents,
                    scope,
                )
            )

        for key, value in node.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                bindings.extend(
                    self._collect_import_alias_bindings(
                        value,
                        existing_bindings,
                        scope_parents,
                        scope,
                    )
                )
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        bindings.extend(
                            self._collect_import_alias_bindings(
                                item,
                                existing_bindings,
                                scope_parents,
                                scope,
                            )
                        )

        return bindings

    def _extract_import_alias_bindings(
        self,
        target: Any,
        value: Any,
        existing_bindings: list[dict[str, Any]],
        scope_parents: dict[str, list[str]],
        scope: str,
    ) -> list[dict[str, Any]]:
        """Extract alias bindings produced by assignment or destructuring."""
        alias_bindings: list[dict[str, Any]] = []
        direct_alias = self._extract_identifier_import_alias_binding(
            target,
            value,
            existing_bindings,
            scope_parents,
            scope,
        )
        if direct_alias:
            alias_bindings.append(direct_alias)

        member_alias = self._extract_import_member_alias_binding(
            target,
            value,
            existing_bindings,
            scope_parents,
            scope,
        )
        if member_alias:
            alias_bindings.append(member_alias)

        alias_bindings.extend(
            self._extract_object_pattern_import_alias_bindings(
                target,
                value,
                existing_bindings,
                scope_parents,
                scope,
            )
        )
        return alias_bindings

    def _extract_identifier_import_alias_binding(
        self,
        target: Any,
        value: Any,
        existing_bindings: list[dict[str, Any]],
        scope_parents: dict[str, list[str]],
        scope: str,
    ) -> dict[str, Any] | None:
        """Convert `const alias = importedBinding` back into an import-like binding."""
        local = self._extract_pattern_target_name(target)
        if not local or not isinstance(value, dict) or value.get("type") != "Identifier":
            return None

        value_name = str(value.get("name") or "").strip()
        if not value_name or value_name == local:
            return None

        for binding in existing_bindings:
            if not self._binding_matches_local(binding, value_name, scope_parents, scope):
                continue
            return self._clone_import_binding(
                binding,
                local=local,
                scope=scope,
                is_alias=True,
            )
        return None

    def _extract_object_pattern_import_alias_bindings(
        self,
        target: Any,
        value: Any,
        existing_bindings: list[dict[str, Any]],
        scope_parents: dict[str, list[str]],
        scope: str,
    ) -> list[dict[str, Any]]:
        """Convert `const { foo } = importedObject` back into practical bindings."""
        if not isinstance(target, dict) or target.get("type") != "ObjectPattern":
            return []
        if not isinstance(value, dict) or value.get("type") != "Identifier":
            return []

        value_name = str(value.get("name") or "").strip()
        if not value_name:
            return []

        bindings: list[dict[str, Any]] = []
        source_bindings = [
            binding
            for binding in existing_bindings
            if self._binding_matches_local(binding, value_name, scope_parents, scope)
        ]
        if not source_bindings:
            return bindings

        for source_binding in source_bindings:
            binding_kind = str(source_binding.get("kind") or "").strip()
            if binding_kind not in {"namespace", "default"}:
                continue
            for prop in target.get("properties", []):
                if not isinstance(prop, dict) or prop.get("type") != "Property":
                    continue
                imported = self._extract_pattern_name(prop.get("key"))
                local = self._extract_pattern_target_name(prop.get("value"))
                if not imported or not local:
                    continue
                kind = "default" if imported == "default" else "named"
                bindings.append(
                    self._clone_import_binding(
                        source_binding,
                        imported=imported,
                        local=local,
                        kind=kind,
                        scope=scope,
                        is_alias=True,
                        is_destructured_alias=True,
                    )
                )

        return bindings

    def _binding_matches_local(
        self,
        binding: dict[str, Any],
        local_name: str,
        scope_parents: dict[str, list[str]],
        scope: str,
    ) -> bool:
        """Return True when an existing binding is visible under the given local name."""
        binding_local = str(binding.get("local") or "").strip()
        binding_scope = str(binding.get("scope") or "global").strip() or "global"
        if binding_local != local_name:
            return False
        if binding_scope == "global":
            return True
        if binding_scope == scope:
            return True
        return binding_scope in scope_parents.get(scope, [])

    def _clone_import_binding(
        self,
        binding: dict[str, Any],
        *,
        local: str,
        scope: str,
        imported: str | None = None,
        kind: str | None = None,
        is_alias: bool = False,
        is_destructured_alias: bool = False,
    ) -> dict[str, Any]:
        """Clone an existing import binding while preserving correlation metadata."""
        cloned = dict(binding)
        cloned["local"] = local
        cloned["scope"] = scope
        if imported is not None:
            cloned["imported"] = imported
        if kind is not None:
            cloned["kind"] = kind
        if is_alias:
            cloned["is_alias"] = True
        if is_destructured_alias:
            cloned["is_destructured_alias"] = True
        return cloned

    def _import_binding_key(self, binding: dict[str, Any]) -> tuple[Any, ...]:
        """Create a stable deduplication key for practical import bindings."""
        return (
            binding.get("source"),
            binding.get("imported"),
            binding.get("local"),
            binding.get("kind"),
            binding.get("scope"),
            bool(binding.get("is_dynamic")),
            bool(binding.get("is_reexport")),
            bool(binding.get("is_reexport_all")),
            bool(binding.get("is_commonjs")),
            bool(binding.get("is_commonjs_reexport")),
            bool(binding.get("is_member_alias")),
            bool(binding.get("is_alias")),
            bool(binding.get("is_destructured_alias")),
        )

    def _extract_import_member_alias_binding(
        self,
        target: Any,
        value: Any,
        existing_bindings: list[dict[str, Any]],
        scope_parents: dict[str, list[str]],
        scope: str,
    ) -> dict[str, Any] | None:
        """Convert `const fn = ns.member` aliases back into import-like bindings."""
        local = self._extract_pattern_target_name(target)
        if not local or not isinstance(value, dict) or value.get("type") != "MemberExpression":
            return None

        object_node = value.get("object")
        property_name = self._extract_pattern_name(value.get("property"))
        if (
            not property_name
            or not isinstance(object_node, dict)
            or object_node.get("type") != "Identifier"
        ):
            return None

        object_name = str(object_node.get("name") or "").strip()
        if not object_name:
            return None

        for binding in existing_bindings:
            binding_local = str(binding.get("local") or "").strip()
            binding_scope = str(binding.get("scope") or "global").strip() or "global"
            binding_kind = str(binding.get("kind") or "").strip()
            if binding_local != object_name:
                continue
            if binding_kind != "namespace":
                continue
            if (
                binding_scope != "global"
                and binding_scope != scope
                and binding_scope not in scope_parents.get(scope, [])
            ):
                continue
            return self._clone_import_binding(
                binding,
                imported=property_name,
                local=local,
                kind="named",
                scope=scope,
                is_alias=True,
                is_destructured_alias=False,
            ) | {"is_member_alias": True}
        return None

    def _extract_dynamic_import_then_bindings(
        self,
        node: Any,
    ) -> list[dict[str, Any]]:
        """Extract simple `.then(param => ...)` bindings fed by dynamic imports."""
        if not isinstance(node, dict):
            return []
        callee = node.get("callee") or {}
        if callee.get("type") != "MemberExpression":
            return []
        property_name = self._extract_pattern_name(callee.get("property"))
        if property_name != "then":
            return []
        source_object = callee.get("object")
        source = self._extract_dynamic_import_source(source_object)
        if not source:
            return []

        for arg in node.get("arguments", []):
            if not isinstance(arg, dict):
                continue
            if arg.get("type") not in {
                "FunctionDeclaration",
                "FunctionExpression",
                "ArrowFunctionExpression",
            }:
                continue
            params = arg.get("params") or []
            if not params:
                return []
            callback_scope = self._derive_dynamic_scope_name(arg)
            return self._extract_dynamic_import_binding_targets(
                params[0],
                source_object,
                callback_scope,
            )
        return []

    def _extract_dynamic_import_binding_targets(
        self,
        target: Any,
        value: Any,
        scope: str,
    ) -> list[dict[str, Any]]:
        """Extract binding targets from a dynamic import assignment/declaration."""
        source = self._extract_dynamic_import_source(value)
        if not source or not isinstance(target, dict):
            return []

        if target.get("type") == "Identifier":
            local = str(target.get("name") or "").strip()
            if not local:
                return []
            return [
                {
                    "source": source,
                    "imported": "*",
                    "local": local,
                    "kind": "namespace",
                    "scope": scope,
                    "is_dynamic": True,
                }
            ]

        if target.get("type") != "ObjectPattern":
            return []

        bindings: list[dict[str, Any]] = []
        for prop in target.get("properties", []):
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                continue
            imported = self._extract_pattern_name(prop.get("key"))
            local = self._extract_pattern_target_name(prop.get("value"))
            if not imported or not local:
                continue
            kind = "default" if imported == "default" else "named"
            bindings.append(
                {
                    "source": source,
                    "imported": imported,
                    "local": local,
                    "kind": kind,
                    "scope": scope,
                    "is_dynamic": True,
                }
            )
        return bindings

    def _extract_dynamic_import_source(self, node: Any) -> str:
        """Extract a literal-like source string from a dynamic import expression."""
        if not isinstance(node, dict):
            return ""

        node_type = node.get("type", "")
        if node_type == "AwaitExpression":
            return self._extract_dynamic_import_source(node.get("argument"))
        if node_type == "CallExpression" and (node.get("callee") or {}).get("type") == "Import":
            source_node = (node.get("arguments") or [{}])[0]
        elif node_type == "ImportExpression":
            source_node = node.get("source", {})
        else:
            return ""

        if source_node.get("type") == "Literal":
            value = source_node.get("value")
            return value if isinstance(value, str) else ""
        if source_node.get("type") == "TemplateLiteral":
            quasis = source_node.get("quasis", [])
            expressions = source_node.get("expressions", [])
            if quasis and not expressions:
                return str(quasis[0].get("value", {}).get("cooked") or "")
        return ""

    def _extract_pattern_name(self, node: Any) -> str:
        """Extract an imported property name from an object pattern key."""
        if not isinstance(node, dict):
            return ""
        node_type = node.get("type", "")
        if node_type == "Identifier":
            return str(node.get("name") or "").strip()
        if node_type == "Literal":
            value = node.get("value")
            return value.strip() if isinstance(value, str) else ""
        return ""

    def _extract_pattern_target_name(self, node: Any) -> str:
        """Extract a local binding target name from an object pattern value."""
        if not isinstance(node, dict):
            return ""
        node_type = node.get("type", "")
        if node_type == "Identifier":
            return str(node.get("name") or "").strip()
        if node_type == "AssignmentPattern":
            return self._extract_pattern_target_name(node.get("left"))
        return ""

    def _derive_dynamic_scope_name(self, node: dict[str, Any]) -> str:
        """Derive a function scope name matching the IR builder's naming scheme."""
        node_type = node.get("type", "")
        prefix_map = {
            "FunctionDeclaration": "function",
            "FunctionExpression": "function_expr",
            "ArrowFunctionExpression": "arrow",
        }
        identifier = (node.get("id") or {}).get("name")
        if identifier:
            return f"function:{identifier}"

        loc = node.get("loc", {})
        start = loc.get("start", {})
        line = start.get("line", 0)
        prefix = prefix_map.get(node_type, "function")
        return f"function:{prefix}@{line}"

    def _build_scoped_calls(
        self,
        ir: IntermediateRepresentation,
    ) -> dict[str, list[str]]:
        """Group function calls by lexical scope for correlation."""
        scoped_calls: dict[str, set[str]] = {}
        for call in ir.function_calls:
            scope = (call.scope or "global").strip() or "global"
            name = (call.full_name or call.name or "").strip()
            if not name:
                continue
            scoped_calls.setdefault(scope, set()).add(name)
        return {scope: sorted(call_names) for scope, call_names in scoped_calls.items()}

    def _find_enclosing_scope(self, line: int, function_defs: list[FunctionDef]) -> str:
        """Find the innermost function scope containing a finding line."""
        if line <= 0:
            return "global"

        matching = [
            func_def
            for func_def in function_defs
            if func_def.line <= line <= max(func_def.end_line, func_def.line)
        ]
        if not matching:
            return "global"

        matching.sort(key=lambda func_def: (func_def.end_line - func_def.line, func_def.line))
        return matching[0].scope

    def _build_scope_parent_map(
        self,
        function_defs: list[FunctionDef],
    ) -> dict[str, list[str]]:
        """Build lexical parent-scope chains from nested function ranges."""
        normalized_defs = [
            func_def
            for func_def in function_defs
            if getattr(func_def, "scope", "") and getattr(func_def, "line", 0) > 0
        ]
        if not normalized_defs:
            return {}

        # The narrowest containing def of another scope, as the former every-pair scan chose
        # it (ties: the earlier def); a later def of the same scope name overrides an earlier one.
        parent_map: dict[str, str] = {}
        for func_def, parent in zip(
            normalized_defs, _innermost_enclosing_scopes(normalized_defs), strict=True
        ):
            if parent is not None:
                parent_map[func_def.scope] = parent

        scope_parents: dict[str, list[str]] = {}
        for scope in parent_map:
            ancestors: list[str] = []
            seen: set[str] = set()
            current = parent_map.get(scope)
            while current and current not in seen:
                ancestors.append(current)
                seen.add(current)
                current = parent_map.get(current)
            if ancestors:
                scope_parents[scope] = ancestors
        return scope_parents

    def _build_snippet(
        self,
        source_content: str,
        line: int,
        context_lines: int = 3,
    ) -> tuple[str, tuple[int, int]]:
        """Build a code snippet around a 1-indexed line."""
        lines = source_content.split("\n")
        start = max(0, line - context_lines - 1)
        end = min(len(lines), line + context_lines)
        snippet = "\n".join(lines[start:end])
        return snippet, (start + 1, end)
