"""Local per-asset execution using the shared isolated slots and existing stores.

Only the child holds parse results and IR. The controller remains the sole
checkpoint writer. Child AST writes use the existing authenticated artifact
boundary; no AST/IR or plaintext temporary file is returned to the controller.
"""

from __future__ import annotations

import asyncio
from bisect import bisect_left, bisect_right
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, cast, overload

from bundleInspector.config import Config
from bundleInspector.core.admission_dimensions import (
    AdmissionDimensions,
    known_virtual_source_count,
)
from bundleInspector.core.asset_analysis import _build_analyzer
from bundleInspector.core.asset_analyzer import (
    AssetAnalyzer,
    VirtualSourceOutcome,
    _virtual_event_summary,
    virtual_source_work_bytes,
)
from bundleInspector.core.asset_executor import (
    SlotOutcome,
    WorkerFailure,
    run_configured_asset_slots,
)
from bundleInspector.core.checkpoint_schedule import DurableCheckpointSchedule
from bundleInspector.core.collection_limits import analysis_unbounded
from bundleInspector.core.completeness_semantics import (
    ANALYSIS_NOTE,
    COVERAGE_PRESERVED_KEY,
    coverage_class,
)
from bundleInspector.core.dedup import SOURCE_ALIAS_URLS_METADATA_KEY, source_alias_urls
from bundleInspector.core.informational_events import status_events
from bundleInspector.core.ir_cache_runtime import build_cached_ir
from bundleInspector.core.parse_cache_runtime import bind_parser_asset, ir_cache_access
from bundleInspector.core.resource_admission import settled_io
from bundleInspector.core.source_limits import AstStorageLimit
from bundleInspector.core.text_decode import asset_text_encoding, decode_js_bytes
from bundleInspector.core.virtual_source_work import (
    VIRTUAL_SOURCE_STATE_KEY,
    SourceKey,
    VirtualSourceBudget,
    VirtualSourceItem,
    VirtualSourceOutcomes,
    admitted_by_key,
    admitted_sources,
    outcome_entries,
    outcome_of,
    outcome_state,
    plan_items,
    restore_outcomes,
    run_virtual_source,
    store_outcome_findings,
)
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingJournal,
    AnalysisFindingReader,
    JournalFindings,
)
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError
from bundleInspector.storage.models import (
    AnalysisFindingBlock,
    Finding,
    JSAsset,
    PipelineCheckpoint,
)
from bundleInspector.storage.source_reference import SourceReference, SourceUnavailable
from bundleInspector.storage.sourcemap_reference import (
    ParsedSourceMapReference,
    SourceMapUnavailable,
)
from bundleInspector.storage.worker_transport import WorkerResourceError

if TYPE_CHECKING:
    from bundleInspector.normalizer.line_mapping import LineMapper

    _LocalMap = SourceMapInfo | ParsedSourceMapReference | None
    # R4-04: a trailing `VirtualSourceOutcomes` carries the outcomes of the script's original
    # sources that their own work items analyzed.
    _LocalAssetPayload = (
        tuple[int, JSAsset, LineMapper | None, _LocalMap]
        | tuple[int, JSAsset, LineMapper | None, _LocalMap, SourceReference]
        | tuple[int, JSAsset, LineMapper | None, _LocalMap, VirtualSourceOutcomes]
        | tuple[int, JSAsset, LineMapper | None, _LocalMap, SourceReference, VirtualSourceOutcomes]
    )

_analyzer: AssetAnalyzer | None = None
_artifacts: ArtifactStore | None = None
# The admitted sources of the map a worker loaded for the last source item (see
# `analyze_local_virtual_source`).
_virtual_map: tuple[ParsedSourceMapReference, dict[SourceKey, str]] | None = None


class LocalVirtualSourceRequest(NamedTuple):
    """R4-04: one original source of a local script's map as its own work item (``position``: its
    position among the source items, like the first element of every slot payload). Without
    content its worker loads the script's map artifact."""

    position: int
    item: VirtualSourceItem
    asset: JSAsset
    sourcemap: ParsedSourceMapReference | None

    @property
    def referenced_bytes(self) -> int:
        return self.sourcemap.source.size if self.item.content is None and self.sourcemap is not None else 0


@dataclass(frozen=True)
class LocalVirtualSourceStorageFailure:
    """The map artifact of a source item failed its storage integrity checks."""

    index: int


def _payload_parts(
    payload: _LocalAssetPayload,
) -> tuple[tuple[Any, ...], VirtualSourceOutcomes | None]:
    """A script payload without, and the outcomes of, its trailing `VirtualSourceOutcomes`."""
    if type(payload[-1]) is VirtualSourceOutcomes:
        return tuple(payload[:-1]), payload[-1]
    return tuple(payload), None


def analyze_local_virtual_source(
    request: LocalVirtualSourceRequest,
) -> VirtualSourceOutcome | LocalVirtualSourceStorageFailure:
    """Worker task (R4-04): analyze one original source of a local script's map in its own window.

    The items of one script run in a row, so each worker loads a script's map once."""
    global _virtual_map
    item = request.item
    content = item.content
    if content is None:
        reference = request.sourcemap
        try:
            if type(reference) is not ParsedSourceMapReference or _artifacts is None:
                raise SourceMapUnavailable()
            if _virtual_map is None or _virtual_map[0] != reference:
                _virtual_map = None
                _virtual_map = (
                    reference, admitted_by_key(
                        asyncio.run(reference.load(_artifacts, request.asset)),
                        # Local input is first-party (the planner decides the same way).
                        unbounded=_analyzer is not None and _analyzer.analysis_unbounded(True),
                    ),
                )
        except (AtomicCommitError, UnsafePathError):
            return LocalVirtualSourceStorageFailure(item.asset_index)
        except MemoryError:
            raise
        except Exception:
            return VirtualSourceOutcome("failed", exception_type="asset_sourcemap_unavailable")
        content = _virtual_map[1].get(item.key)
        if content is None:
            return VirtualSourceOutcome("failed", exception_type="asset_sourcemap_unavailable")
    assert _analyzer is not None
    return run_virtual_source(_analyzer, item.source_path, content, True)
_GROUPS_KEY = "isolated_finding_counts_v1"
_ORDER_KEY = "isolated_asset_order_v1"


@dataclass
class LocalAssetResult:
    index: int
    parse_success: bool = False
    parser_used: str | None = None
    parse_errors: list[str] = field(default_factory=list)
    ast_hash: str | None = None
    ast_persisted: bool = False
    ast_skipped_large: bool = False
    analyzed: bool = False
    findings: list[Finding] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    failure_code: str | None = None
    fatal_storage_error: bool = False
    degraded_parse_count: int = 0
    analysis_errors_added: bool = False
    # The diagnostics this analysis appended to the asset (the per-asset aggregate's
    # contributions, see `asset_aggregate_issue_details`).
    analysis_contributions: list[str] = field(default_factory=list)


def asset_aggregate_issue_details(
    contributions: Iterable[str],
    events: Iterable[object],
) -> dict[str, Any]:
    """Completeness details of the per-asset ``asset_analysis_incomplete`` aggregate (CMP-01).

    ``contributions`` are the diagnostics the aggregate stands for (the strings its producer
    appended to the asset while analyzing it); ``events`` are that asset's analysis events. The
    aggregate preserves coverage only when it stands for at least one diagnostic and every one is
    the summary (``core.asset_analyzer._virtual_event_summary``) of an event that is itself an
    analysis note (``core.completeness_semantics.coverage_class``) and of no coverage-loss event.
    A parser or IR diagnostic, an unexplained diagnostic or a summary shared with a loss event
    keeps the conservative coverage-loss meaning. Every producer (local legacy, local isolated,
    remote serial and parallel) uses this one function, so their completeness stays identical.
    """
    note_summaries: set[str] = set()
    loss_summaries: set[str] = set()
    for event in events:
        if not isinstance(event, dict):
            continue
        summary = _virtual_event_summary(event)
        if summary is None:
            continue
        # The issue code `_promote_analysis_events` gives the event's component (the summarized
        # components: enrichment, virtual sources, and the rules a work deadline left incomplete).
        component = str(event.get("component", ""))
        if component == "asset_enrichment":
            code = "finding_enrichment_failed"
        elif component.startswith("virtual_source"):
            code = "virtual_source_analysis_incomplete"
        elif component.startswith("custom_rule"):
            code = "custom_rule_analysis_incomplete"
        else:
            code = "rule_analysis_incomplete"
        if coverage_class({"code": code, "details": event}) == ANALYSIS_NOTE:
            note_summaries.add(summary)
        else:
            loss_summaries.add(summary)
    contributed = list(contributions)
    if contributed and all(
        entry in note_summaries and entry not in loss_summaries for entry in contributed
    ):
        return {COVERAGE_PRESERVED_KEY: True}
    return {}


def initialize_local_asset_worker(config: Config, artifact_path: Path | None) -> None:
    global _analyzer, _artifacts
    _artifacts = ArtifactStore(artifact_path) if artifact_path is not None else None
    _analyzer = _build_analyzer(config, _artifacts)


def analyze_local_asset_task(payload: _LocalAssetPayload) -> LocalAssetResult:
    global _virtual_map
    _virtual_map = None
    payload, virtual_outcomes = _payload_parts(payload)
    # A direct four-item task retains the existing in-memory/testing contract.
    index, asset, line_mapper, sourcemap = payload[:4]
    outcome = LocalAssetResult(index, parse_errors=list(asset.parse_errors))
    if len(payload) == 5:
        reference = payload[4]
        try:
            if type(reference) is not SourceReference or _artifacts is None:
                raise SourceUnavailable()
            asset.content = asyncio.run(reference.load(_artifacts, asset))
        except (AtomicCommitError, UnsafePathError):
            outcome.fatal_storage_error = True
            return outcome
        except MemoryError:
            raise
        except Exception:
            outcome.failure_code = "asset_source_unavailable"
            return outcome
    assert _analyzer is not None
    try:
        if type(sourcemap) is ParsedSourceMapReference:
            try:
                if _artifacts is None:
                    raise SourceMapUnavailable()
                sourcemap = asyncio.run(sourcemap.load(_artifacts, asset))
            except (AtomicCommitError, UnsafePathError):
                outcome.fatal_storage_error = True
                return outcome
            except MemoryError:
                raise
            except Exception:
                outcome.failure_code = "asset_sourcemap_unavailable"
                return outcome
        with bind_parser_asset(_analyzer.parser, asset):
            return _analyze_loaded_asset(
                asset, line_mapper, cast("SourceMapInfo | None", sourcemap), outcome,
                virtual_outcomes.outcomes if virtual_outcomes is not None else None,
            )
    finally:
        # Reusable builders retain their last IR/AST unless explicitly released.
        _analyzer.ir_builder._current_ir = None
        if len(payload) == 5:
            asset.content = b""


def _analyze_loaded_asset(
    asset: JSAsset, line_mapper: LineMapper | None,
    sourcemap: SourceMapInfo | None, outcome: LocalAssetResult,
    virtual_source_outcomes: Mapping[tuple[str, str], VirtualSourceOutcome] | None = None,
) -> LocalAssetResult:
    assert _analyzer is not None
    content = decode_js_bytes(asset.content, encoding=asset_text_encoding(asset))
    try:
        parsed = _analyzer.parser.parse(content, language_hint=asset.language_hint)
        outcome.parser_used = parsed.parser_used
        outcome.parse_errors.extend(parsed.errors)
        if not (parsed.success and parsed.ast):
            outcome.failure_code = "parse_failed"
            return outcome
        ir = build_cached_ir(
            _analyzer.ir_builder, parsed, asset.url, asset.content_hash,
            cache_access=ir_cache_access(_analyzer.parser, parsed, content, asset.language_hint),
        )
        outcome.parse_success = True
        if getattr(ir, "partial", False):
            outcome.parse_errors.extend(ir.errors)
        outcome.degraded_parse_count = len(outcome.parse_errors)
        if _artifacts is not None:
            try:
                outcome.ast_hash = asyncio.run(_artifacts.store_ast(parsed.ast, asset.content_hash))
                outcome.ast_persisted = True
            except AstStorageLimit:
                outcome.ast_skipped_large = True
            except (AtomicCommitError, UnsafePathError):
                outcome.fatal_storage_error = True
                return outcome
            except Exception:
                outcome.failure_code = "ast_persistence_failed"
        else:
            # There is no durable AST to reference in this storage-unavailable run.
            outcome.failure_code = "ast_persistence_failed"
        # Do not retain the ParseResult in addition to the IR during rule execution.
        del parsed
    except MemoryError:
        raise
    except Exception:
        outcome.failure_code = "parse_exception"
        return outcome

    context = AnalysisContext(
        file_url=asset.url,
        file_hash=asset.content_hash,
        source_content=content,
        is_first_party=True,
    )
    context.metadata[SOURCE_ALIAS_URLS_METADATA_KEY] = source_alias_urls(
        asset.url, (item.url for item in asset.provenance)
    )
    try:
        outcome.findings = _analyzer.analyze_prebuilt_ir(
            ir,
            context,
            line_mapper=line_mapper,
            sourcemap=sourcemap,
            virtual_source_outcomes=virtual_source_outcomes,
        )
        outcome.events = [
            dict(event)
            for event in context.metadata.get("analysis_incomplete", [])
            if isinstance(event, dict)
        ]
        for event in outcome.events:
            summary = _virtual_event_summary(event)
            if summary and summary not in outcome.parse_errors:
                outcome.parse_errors.append(summary)
                outcome.analysis_errors_added = True
                outcome.analysis_contributions.append(summary)
        for error in getattr(ir, "errors", ()) or ():
            if error not in outcome.parse_errors:
                outcome.parse_errors.append(error)
                outcome.analysis_errors_added = True
                outcome.analysis_contributions.append(error)
        outcome.analyzed = True
    except Exception:
        outcome.failure_code = "analysis_exception"
    return outcome


class _JournalFindingRange(Sequence[Finding]):
    """An authenticated ordinal range whose boundaries may split a journal page."""

    def __init__(self, source: JournalFindings, offset: int, count: int):
        self.source = source
        self.offset = offset
        self._count = count

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Finding]:
        with AnalysisFindingReader(self.source) as reader:
            for index in range(self.offset, self.offset + self._count):
                yield reader.get(index)

    @overload
    def __getitem__(self, index: int) -> Finding: ...

    @overload
    def __getitem__(self, index: slice) -> list[Finding]: ...

    def __getitem__(self, index: int | slice) -> Finding | list[Finding]:
        with AnalysisFindingReader(self.source) as reader:
            if isinstance(index, slice):
                return [reader.get(self.offset + item) for item in range(*index.indices(self._count))]
            if index < 0:
                index += self._count
            if not 0 <= index < self._count:
                raise IndexError("finding index out of range")
            return reader.get(self.offset + index)


def _restore_groups(
    assets: list[JSAsset],
    checkpoint: PipelineCheckpoint | None,
    findings: Sequence[Finding] | None = None,
    journal: AnalysisFindingJournal | None = None,
) -> tuple[dict[str, Sequence[Finding]], set[str]]:
    if checkpoint is None:
        return {}, set()
    counts = checkpoint.stage_state.get(_GROUPS_KEY)
    stored_order = checkpoint.stage_state.get(_ORDER_KEY)
    completed = checkpoint.stage_state.get("analyze_complete_assets", [])
    findings = checkpoint.findings if findings is None else findings
    known = {asset.id for asset in assets}
    if counts is None:
        # An older checkpoint has no per-asset finding ownership proof. Rebuild
        # from its authenticated normalized sources, never guess ownership by URL.
        return {}, set()
    if (
        not isinstance(counts, dict)
        or len(known) != len(assets)
        or not isinstance(stored_order, list)
        or len(stored_order) != len(assets)
        or any(type(key) is not str or key not in known for key in stored_order)
        or len(set(stored_order)) != len(assets)
        or not isinstance(completed, list)
        or any(type(key) is not str or key not in known for key in counts)
        or any(type(count) is not int or count < 0 for count in counts.values())
        or any(type(key) is not str or key not in counts for key in completed)
        or len(set(completed)) != len(completed)
        or sum(counts.values()) != len(findings)
    ):
        raise WorkerFailure("local_asset_checkpoint_groups_invalid")
    completed_set = set(completed)
    groups: dict[str, Sequence[Finding]] = {}
    offset = 0
    blocks = findings.blocks if type(findings) is JournalFindings else ()
    block_ends = []
    block_end = 0
    for block in blocks:
        block_end += block.count
        block_ends.append(block_end)
    for key in stored_order:
        count = counts.get(key, 0)
        if type(findings) is JournalFindings:
            if journal is None:
                raise WorkerFailure("local_asset_checkpoint_groups_invalid")
            if key in completed_set:
                first = bisect_right(block_ends, offset)
                end = bisect_left(block_ends, offset + count) + 1 if count else first
                selected = JournalFindings(journal, blocks[first:end])
                start_offset = offset - (block_ends[first - 1] if first else 0)
                # Correlation/finalization preserve record order but repack pages.
                # Authenticated asset counts/order bind the ordinal interval;
                # page boundaries are an encoding choice, not asset ownership.
                groups[key] = (selected if start_offset == 0 and len(selected) == count
                               else _JournalFindingRange(selected, start_offset, count))
        elif key in completed_set:
            groups[key] = findings[offset : offset + count]
        offset += count
    return groups, completed_set


async def journal_local_checkpoint_findings(
    assets: list[JSAsset],
    checkpoint: PipelineCheckpoint,
    journal: AnalysisFindingJournal,
    findings: Sequence[Finding] | None = None,
) -> tuple[JournalFindings, dict[str, Any]]:
    """Migrate proven completed groups without retaining the legacy finding list."""
    groups, completed = _restore_groups(assets, checkpoint, findings, journal)
    blocks: list[AnalysisFindingBlock] = []
    counts = {}
    for asset in assets:
        if asset.id not in groups:
            continue
        group = groups[asset.id]
        stored = JournalFindings(journal)
        await settled_io(stored.extend, group)
        blocks.extend(stored.blocks)
        counts[asset.id] = len(stored)
    return JournalFindings(journal, blocks), {
        "analyze_complete_assets": sorted(completed),
        _GROUPS_KEY: counts,
        _ORDER_KEY: [asset.id for asset in assets],
    }


async def _local_virtual_sources_of(
    asset: JSAsset, sourcemap: object, store: ArtifactStore | None, *, unbounded: bool = False,
) -> list[tuple[str, str | None, tuple[str, str], int]]:
    """The original sources the script's item would analyze; a map held as an artifact is loaded
    here once to plan them, and each item's worker loads it itself."""
    keep_content = isinstance(sourcemap, SourceMapInfo)
    if not keep_content:
        if type(sourcemap) is not ParsedSourceMapReference or store is None:
            return []
        try:
            # As for the worker payloads: the reference, never raw map bytes, identifies the map.
            sourcemap = await sourcemap.load(store, asset.model_copy(update={"sourcemap_content": None}))
        except (AtomicCommitError, UnsafePathError):
            raise
        except MemoryError:
            raise
        except Exception:
            # The script's own item reports its unavailable map.
            return []
    admitted = await settled_io(
        admitted_sources, cast("SourceMapInfo", sourcemap), unbounded=unbounded,
    )
    return [
        (path, content if keep_content else None, key, size)
        for path, content, key, size in admitted
    ]


async def run_local_isolated_analysis(
    assets: list[JSAsset],
    *,
    config: Config,
    artifact_path: Path | None,
    line_mappers: dict[str, Any],
    sourcemaps: dict[str, Any],
    checkpoint: PipelineCheckpoint | None,
    store_asset: Callable[..., Awaitable[bool]],
    publish_checkpoint: Callable[..., Awaitable[bool]],
    add_issue: Callable[..., None],
    promote_events: Callable[[object], Any],
    record_asset: Callable[[JSAsset, str], None],
    retry_barriers: set[str],
    update: Callable[[int, int], None],
    checkpoint_enabled: bool,
    source_references: dict[str, SourceReference] | None = None,
    finding_journal: AnalysisFindingJournal | None = None,
    restored_findings: Sequence[Finding] | None = None,
    record_cross_module_summary: Callable[[object], object] | None = None,
    record_module_export_summary: Callable[[object], object] | None = None,
) -> list[Finding] | JournalFindings:
    groups, completed = _restore_groups(assets, checkpoint, restored_findings, finding_journal)
    if finding_journal is not None:
        for key, group in tuple(groups.items()):
            if type(group) is not JournalFindings:
                stored = JournalFindings(finding_journal)
                await settled_io(stored.extend, group)
                groups[key] = stored
    order = [asset.id for asset in assets]
    schedule = DurableCheckpointSchedule.for_performance(
        config.performance,
        observed_count=len(completed), durable_count=len(completed)
    )
    pending = [asset for asset in assets if asset.id not in completed]

    # R4-04 (`core.virtual_source_work`): each admitted original source of a script's map is its
    # own work item, before the scripts; completed and failed outcomes are durable once received.
    pending_hashes = {asset.content_hash for asset in pending}
    known, source_state = await settled_io(
        restore_outcomes,
        checkpoint.stage_state.get(VIRTUAL_SOURCE_STATE_KEY) if checkpoint is not None else None,
        finding_journal, pending_hashes,
    )
    planning_store = ArtifactStore(artifact_path) if artifact_path is not None else None
    budget = VirtualSourceBudget()
    source_items: list[VirtualSourceItem] = []
    source_plans: dict[int, tuple[dict[tuple[str, str], VirtualSourceOutcome], int]] = {}
    for index, asset in enumerate(pending):
        admitted = await _local_virtual_sources_of(
            asset, sourcemaps.get(asset.id), planning_store,
            # Local input is first-party: the F-05 budgets apply unless --bounded-first-party.
            unbounded=analysis_unbounded(config.crawler, True),
        )
        if admitted:
            planned, reused, inline_bytes = plan_items(
                index, admitted, known.get(asset.content_hash, {}), budget,
            )
            source_items.extend(planned)
            source_plans[index] = (reused, inline_bytes)
    del planning_store
    received_sources: dict[int, VirtualSourceOutcome] = {}
    source_schedule = DurableCheckpointSchedule.for_performance(
        config.performance, observed_count=0, durable_count=0,
    )

    # Scripts whose analysis result arrived (their sources' outcomes are merged).
    analyzed_ids: set[str] = set()

    def source_checkpoint_state() -> dict[str, Any]:
        # Only scripts whose own result has not arrived need their sources' outcomes.
        return {
            VIRTUAL_SOURCE_STATE_KEY: outcome_entries(source_state, (
                asset.content_hash for asset in pending
                if asset.id not in completed and asset.id not in analyzed_ids
            )),
        }

    async def receive_source(slot: SlotOutcome) -> bool:
        if (
            type(slot.index) is not int or not 0 <= slot.index < len(source_items)
            or slot.index in received_sources
        ):
            raise WorkerFailure("virtual_source_result_identity_invalid")
        value = slot.error if slot.error is not None else slot.value
        if type(value) is LocalVirtualSourceStorageFailure:
            raise WorkerFailure("local_asset_storage_integrity_failed")
        outcome = outcome_of(value)
        received_sources[slot.index] = outcome
        if finding_journal is None or outcome.status == "deadline":
            return False
        item = source_items[slot.index]
        blocks = await store_outcome_findings(finding_journal, outcome)
        if blocks is None:
            return False
        source_state.setdefault(pending[item.asset_index].content_hash, []).append(
            outcome_state(item.key, outcome, blocks),
        )
        if not checkpoint_enabled or not source_schedule.observe():
            return False
        return await publish_checkpoint(
            source_schedule,
            "normalize",
            assets=assets,
            findings=flattened(),
            line_mappers_map=line_mappers,
            stage_state={
                "analyze_complete_assets": sorted(completed),
                _GROUPS_KEY: {key: len(groups[key]) for key in order if key in groups},
                _ORDER_KEY: list(order),
                **source_checkpoint_state(),
            },
        )
    for asset in assets:
        if asset.id in completed:
            record_asset(asset, "partial" if asset.parse_errors else "completed")

    def flattened() -> list[Finding] | JournalFindings:
        if finding_journal is not None:
            return JournalFindings(finding_journal, tuple(
                block
                for key in order
                if key in groups
                for block in cast(JournalFindings, groups[key]).blocks
            ))
        return [finding for key in order for finding in groups.get(key, ())]

    async def publish(*, force: bool = False) -> bool:
        if not force and not schedule.publication_due:
            return False
        return await publish_checkpoint(
            schedule,
            "analyze" if force else "normalize",
            assets=assets,
            findings=flattened(),
            line_mappers_map=line_mappers,
            stage_state={
                "analyze_complete_assets": sorted(completed),
                _GROUPS_KEY: {key: len(groups[key]) for key in order if key in groups},
                _ORDER_KEY: list(order),
                **source_checkpoint_state(),
            },
            force=force,
        )

    handled = len(completed)

    async def receive(slot: SlotOutcome) -> bool:
        nonlocal handled
        asset = pending[slot.index]
        if slot.error is not None:
            result = LocalAssetResult(
                slot.index,
                failure_code=(
                    slot.error.code
                    if isinstance(slot.error, WorkerResourceError)
                    else "asset_analysis_timeout"
                    if isinstance(slot.error, TimeoutError)
                    else "asset_analysis_failed"
                ),
            )
        else:
            result = slot.value
            if type(result) is not LocalAssetResult or result.index != slot.index:
                raise WorkerFailure("local_asset_result_identity_invalid")
            if record_cross_module_summary is not None:
                # TNT-08: the worker's findings carry the asset's cross-module summary
                # (core.asset_analyzer.AssetFindings); the caller links them before correlation.
                record_cross_module_summary(
                    getattr(result.findings, "cross_module_summary", None)
                )
            if record_module_export_summary is not None:
                # F02-5: likewise the asset's module-export summary (resolved across chunks).
                record_module_export_summary(
                    getattr(result.findings, "module_export_summary", None)
                )
        if result.fatal_storage_error:
            raise WorkerFailure("local_asset_storage_integrity_failed")
        if result.analyzed:
            analyzed_ids.add(asset.id)
        asset.parse_success = result.parse_success
        asset.parser_used = result.parser_used
        if slot.error is None:
            # The worker starts with the normalization diagnostics; do not append
            # them twice or deduplicate native parser diagnostics as a side effect.
            asset.parse_errors = list(result.parse_errors)
        asset.ast_hash = result.ast_hash if result.ast_persisted else None
        if finding_journal is not None:
            stored = JournalFindings(finding_journal)
            await settled_io(stored.extend, result.findings)
            groups[asset.id] = stored
        else:
            groups[asset.id] = result.findings
        promote_events(result.events)
        if result.analysis_errors_added:
            add_issue(
                "asset_analysis_incomplete",
                "analyze",
                "A JavaScript asset was not fully analyzed",
                retryable=False,
                details=asset_aggregate_issue_details(
                    result.analysis_contributions, result.events,
                ),
            )
        if result.degraded_parse_count:
            add_issue(
                "degraded_parse",
                "parse",
                f"Parser reported degraded coverage for {asset.url}",
                retryable=False,
                affected_count=result.degraded_parse_count,
            )
        if result.ast_skipped_large:
            add_issue(AstStorageLimit.code, "parse", AstStorageLimit.message,
                      retryable=False, details={"coverage_preserved": True})
        if result.failure_code is not None:
            stage = (
                "parse"
                if result.failure_code
                in {"parse_failed", "parse_exception", "ast_persistence_failed"}
                else "analyze"
            )
            add_issue(
                result.failure_code,
                stage,
                "A local asset did not complete isolated analysis or persistence",
                retryable=True,
            )
        persisted = await store_asset(asset, stage="analyze")
        if result.analyzed and result.ast_persisted and persisted:
            completed.add(asset.id)
            asset_partial = bool(asset.parse_errors) or bool(status_events(result.events))
            record_asset(asset, "partial" if asset_partial else "completed")
        else:
            retry_barriers.add("normalize")
            record_asset(asset, "partial" if result.analyzed else "failed")
        if checkpoint_enabled:
            schedule.observe()
        acknowledged = await publish()
        handled += 1
        update(handled, len(assets))
        return acknowledged

    def payloads() -> Iterator[_LocalAssetPayload]:
        for index, asset in enumerate(pending):
            payload: tuple[int, JSAsset, LineMapper | None, _LocalMap] = (
                index,
                asset,
                line_mappers.get(asset.id) or line_mappers.get(asset.content_hash),
                sourcemaps.get(asset.id),
            )
            reference = (source_references or {}).get(asset.id)
            # Raw source-map bytes are represented by a parsed map or reference.
            # A shallow copy keeps task-local mutations out of the controller.
            if reference is not None or type(payload[3]) is ParsedSourceMapReference:
                payload = (
                    index, asset.model_copy(update={"sourcemap_content": None}),
                    payload[2], payload[3],
                )
            outcomes: tuple[VirtualSourceOutcomes, ...] = ()
            if index in source_plans:
                reused, inline_bytes = source_plans[index]
                merged = dict(reused)
                for position, item in enumerate(source_items):
                    if item.asset_index == index:
                        merged[item.key] = received_sources[position]
                outcomes = (VirtualSourceOutcomes(merged, inline_bytes),)
            if reference is not None:
                yield cast("_LocalAssetPayload", (*payload, reference, *outcomes))
            else:
                yield cast("_LocalAssetPayload", (*payload, *outcomes))

    def referenced_bytes(payload: _LocalAssetPayload) -> int:
        base, _outcomes = _payload_parts(payload)
        source_size = base[4].size if len(base) == 5 else 0
        map_size = base[3].source.size if type(base[3]) is ParsedSourceMapReference else 0
        return source_size + map_size

    def work_bytes(payload: _LocalAssetPayload) -> int:
        base, outcomes = _payload_parts(payload)
        return (base[4].size if len(base) == 5 else len(base[1].content)) + (
            outcomes.inline_bytes if outcomes is not None
            else virtual_source_work_bytes(base[3], unbounded=local_unbounded)
        )

    # Local input is first-party (F-05 §10): its windows, admission and budgets are the
    # first-party ones unless `--bounded-first-party`.
    local_unbounded = analysis_unbounded(config.crawler, True)

    if source_items:
        await run_configured_asset_slots(
            analyze_local_virtual_source,
            (LocalVirtualSourceRequest(
                position,
                item,
                pending[item.asset_index].model_copy(update={"content": b"", "sourcemap_content": None}),
                sourcemaps.get(pending[item.asset_index].id)
                if type(sourcemaps.get(pending[item.asset_index].id)) is ParsedSourceMapReference else None,
            ) for position, item in enumerate(source_items)),
            config=config,
            initializer=initialize_local_asset_worker,
            initargs=(config, artifact_path),
            on_result=receive_source,
            retain_values=False,
            referenced_input_bytes=lambda request: request.referenced_bytes,
            input_dimensions=lambda _request: AdmissionDimensions(virtual_sources=1),
            work_bytes=lambda request: request.item.size,
            unbounded=lambda _request: local_unbounded,
        )
        if len(received_sources) != len(source_items):
            raise WorkerFailure("virtual_source_result_missing")

    await run_configured_asset_slots(
        analyze_local_asset_task,
        payloads(),
        config=config,
        initializer=initialize_local_asset_worker,
        initargs=(config, artifact_path),
        on_result=receive,
        retain_values=False,
        referenced_input_bytes=referenced_bytes,
        input_dimensions=lambda payload: AdmissionDimensions(
            virtual_sources=known_virtual_source_count(payload[3], asset=payload[1]),
        ),
        work_bytes=work_bytes,
        unbounded=lambda _payload: local_unbounded,
    )
    await publish(force=True)
    return flattened()
