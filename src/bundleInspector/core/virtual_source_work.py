"""R4-04: the original sources of a source map are their own work items.

A script's work item used to analyze its map's original sources (``sourcesContent``,
`AssetAnalyzer._analyze_virtual_sources`) itself, inside the script's window; under load that
window ended before every source was analyzed. Now each source the script's item would analyze
(`asset_analyzer.admitted_virtual_sources`) is one work item with its own window
(base + size rule on the source's bytes), run on any worker before the script items of the same
executor. The script's item merges each `VirtualSourceOutcome` in the source's place, exactly as it
merges a source it analyzes itself, so the output is byte-identical whenever no window ends early.
A source whose window ended is disclosed as before
(``virtual_source_analysis_incomplete {analysis_deadline, skipped_sources}``).

Completed and failed outcomes are durable once received: their findings are pages of the analysis
journal and their events are checkpoint state (`VIRTUAL_SOURCE_STATE_KEY`), so a resumed run never
analyzes a finished source again (an outcome with a finding over the journal's record limit is not
made durable: it is analyzed again). Per analyze stage at most `MAX_RUN_VIRTUAL_SOURCE_ITEMS` sources
(`MAX_RUN_VIRTUAL_SOURCE_ITEM_BYTES`) become items; the others stay with their script's item, whose
window counts them, as before.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from bundleInspector.core.asset_analyzer import VirtualSourceOutcome, admitted_virtual_sources
from bundleInspector.core.performance_metrics import measured_span
from bundleInspector.storage.report_record_spool import SpoolLimitError

if TYPE_CHECKING:
    from bundleInspector.core.asset_analyzer import AssetAnalyzer
    from bundleInspector.normalizer.sourcemap import SourceMapInfo
    from bundleInspector.storage.analysis_finding_journal import AnalysisFindingJournal
    from bundleInspector.storage.models import AnalysisFindingBlock

MAX_RUN_VIRTUAL_SOURCE_ITEMS = 4096
MAX_RUN_VIRTUAL_SOURCE_ITEM_BYTES = 256 * 1024 * 1024
VIRTUAL_SOURCE_STATE_KEY = "virtual_source_outcomes"
_STATUSES = frozenset({"completed", "failed"})

SourceKey = tuple[str, str]


@dataclass(frozen=True, slots=True)
class VirtualSourceItem:
    """One admitted original source of one script, analyzed by its own work item.

    ``content`` is ``None`` when the item's worker loads the script's map artifact itself.
    """

    asset_index: int
    source_path: str
    key: SourceKey
    size: int
    content: str | None


@dataclass(frozen=True, slots=True)
class VirtualSourceOutcomes:
    """The outcomes a script's work item merges, and the bytes of its admitted sources that have
    none: its item analyzes those itself and its window counts them."""

    outcomes: Mapping[SourceKey, VirtualSourceOutcome]
    inline_bytes: int


class VirtualSourceBudget:
    """The per-analyze-stage bound on separate source items."""

    def __init__(self) -> None:
        self.items = 0
        self.size = 0

    def admit(self, size: int) -> bool:
        if (
            self.items >= MAX_RUN_VIRTUAL_SOURCE_ITEMS
            or self.size + size > MAX_RUN_VIRTUAL_SOURCE_ITEM_BYTES
        ):
            return False
        self.items += 1
        self.size += size
        return True


def admitted_sources(
    sourcemap: SourceMapInfo | None, *, unbounded: bool = False,
) -> list[tuple[str, str, SourceKey, int]]:
    """``(path, content, key, UTF-8 bytes)`` of the sources a script's item would analyze.

    ``unbounded``: the script is a first-party asset with the F-05 budgets
    (`collection_limits.analysis_unbounded`); planner and worker pass the same value.
    """
    return [
        (path, content, key, len(content.encode("utf-8", "surrogatepass")))
        for path, content, key in admitted_virtual_sources(sourcemap, unbounded=unbounded)
    ]


def plan_items(
    asset_index: int,
    admitted: Sequence[tuple[str, str | None, SourceKey, int]],
    known: Mapping[SourceKey, VirtualSourceOutcome],
    budget: VirtualSourceBudget,
) -> tuple[list[VirtualSourceItem], dict[SourceKey, VirtualSourceOutcome], int]:
    """The items of one script's admitted sources that have no durable outcome yet (within the
    run budget), the durable outcomes it reuses, and the bytes left to its own item."""
    items: list[VirtualSourceItem] = []
    reused: dict[SourceKey, VirtualSourceOutcome] = {}
    inline_bytes = 0
    for path, content, key, size in admitted:
        outcome = known.get(key)
        if outcome is not None:
            reused[key] = outcome
        elif budget.admit(size):
            items.append(VirtualSourceItem(asset_index, path, key, size, content))
        else:
            inline_bytes += size
    return items, reused, inline_bytes


def run_virtual_source(
    analyzer: AssetAnalyzer, source_path: str, content: str, is_first_party: bool,
) -> VirtualSourceOutcome:
    """Analyze one original source as the script's item would (``AnalysisDeadlineReached``, the
    end of this item's window, propagates)."""
    events: list[dict[str, Any]] = []
    sarg: list[Any] = []
    try:
        with measured_span("virtual_source"):
            findings = analyzer._analyze_one_virtual_source(
                source_path, content, is_first_party,
                incomplete_events=events, semantic_sarg_sink=sarg,
            )
    except Exception as error:
        return VirtualSourceOutcome("failed", exception_type=type(error).__name__)
    finally:
        # Reusable builders retain their last IR unless explicitly released.
        analyzer.ir_builder._current_ir = None
    return VirtualSourceOutcome("completed", tuple(findings), tuple(events), tuple(sarg))


def select_source(
    sourcemap: SourceMapInfo | None, key: SourceKey, *, unbounded: bool = False,
) -> str | None:
    """The content of one admitted source of a loaded map, by key."""
    return admitted_by_key(sourcemap, unbounded=unbounded).get(key)


def admitted_by_key(
    sourcemap: SourceMapInfo | None, *, unbounded: bool = False,
) -> dict[SourceKey, str]:
    """The admitted sources of a loaded map by key: a worker keeps this for the map it loaded last,
    so each of that script's source items finds its text without planning the map again."""
    return {
        key: content
        for _path, content, key in admitted_virtual_sources(sourcemap, unbounded=unbounded)
    }


def outcome_of(result: object) -> VirtualSourceOutcome:
    """A source item's result: its outcome, or the end of its window or the failure that ended it."""
    if type(result) is VirtualSourceOutcome:
        return result
    if isinstance(result, TimeoutError):
        return VirtualSourceOutcome("deadline")
    code = getattr(result, "code", None)
    return VirtualSourceOutcome(
        "failed", exception_type=code if type(code) is str and code else type(result).__name__,
    )


async def store_outcome_findings(
    journal: AnalysisFindingJournal, outcome: VirtualSourceOutcome,
) -> tuple[AnalysisFindingBlock, ...] | None:
    """Journal pages holding exactly an outcome's findings, or ``None`` when one of them is over the
    record limit or the journal quotas leave no room for them: such an outcome is not made durable
    (a resumed run analyzes the source again) rather than stored differently from what its script's
    item merges."""
    from bundleInspector.core.resource_admission import settled_io
    from bundleInspector.storage.analysis_finding_journal import (
        AnalysisFindingLimitError,
        JournalFindings,
    )

    rows = JournalFindings(journal, record_limit_rule=False)
    if outcome.findings:
        try:
            await settled_io(rows.extend, outcome.findings)
        except SpoolLimitError as error:
            if error.scope != "record":
                raise
            return None
        except AnalysisFindingLimitError as error:
            if error.reason is None:
                raise
            return None
    return rows.blocks


def outcome_state(
    key: SourceKey, outcome: VirtualSourceOutcome, blocks: Iterable[AnalysisFindingBlock],
) -> dict[str, Any]:
    """The durable (checkpoint) form of a completed or failed outcome whose findings are journal
    pages; its semantic SARG materializations stay in memory, as an asset's do."""
    return {
        "path": key[0], "sha256": key[1], "status": outcome.status,
        "exception_type": outcome.exception_type,
        "events": [dict(event) for event in outcome.events],
        "blocks": [block.model_dump(mode="json") for block in blocks],
    }


def restore_outcomes(
    state: object, journal: AnalysisFindingJournal | None, pending_hashes: Iterable[str],
) -> tuple[dict[str, dict[SourceKey, VirtualSourceOutcome]], dict[str, list[dict[str, Any]]]]:
    """The durable outcomes of a checkpoint for the scripts still to analyze, by script content
    hash, and the entries they came from. An entry of another shape is left out (its source is
    analyzed again); a journal page that does not authenticate fails."""
    from bundleInspector.storage.analysis_finding_journal import JournalFindings
    from bundleInspector.storage.models import AnalysisFindingBlock

    restored: dict[str, dict[SourceKey, VirtualSourceOutcome]] = {}
    entries_by_hash: dict[str, list[dict[str, Any]]] = {}
    if type(state) is not dict or journal is None:
        return restored, entries_by_hash
    pending = set(pending_hashes)
    for asset_hash, entries in state.items():
        if type(asset_hash) is not str or asset_hash not in pending or type(entries) is not list:
            continue
        for entry in entries:
            if (
                type(entry) is not dict
                or set(entry) != {"path", "sha256", "status", "exception_type", "events", "blocks"}
                or type(entry["path"]) is not str or type(entry["sha256"]) is not str
                or entry["status"] not in _STATUSES or type(entry["exception_type"]) is not str
                or type(entry["events"]) is not list
                or any(type(event) is not dict for event in entry["events"])
                or type(entry["blocks"]) is not list
            ):
                continue
            try:
                blocks = [AnalysisFindingBlock.model_validate(block) for block in entry["blocks"]]
            except ValueError:
                continue
            findings = tuple(JournalFindings(journal, blocks))
            restored.setdefault(asset_hash, {})[(entry["path"], entry["sha256"])] = VirtualSourceOutcome(
                entry["status"], findings, tuple(entry["events"]), (), entry["exception_type"],
            )
            entries_by_hash.setdefault(asset_hash, []).append(entry)
    return restored, entries_by_hash


def outcome_entries(
    state: Mapping[str, Sequence[dict[str, Any]]], pending_hashes: Iterable[str],
) -> dict[str, list[dict[str, Any]]]:
    """The durable outcome state of the scripts still to analyze (a finished script needs none)."""
    pending = set(pending_hashes)
    return {asset_hash: list(entries) for asset_hash, entries in state.items() if asset_hash in pending}
