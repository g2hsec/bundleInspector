"""Native correlation over journal references instead of retained raw findings.

The graph still owns its derived indexes, edges and clusters. Raw models are
read through a bounded cache; graph mutations are replayed into a new journal
generation only after correlation succeeds. Public Report APIs remain native.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import cmp_to_key
from typing import Any, cast

from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingReader,
    JournalFindings,
)
from bundleInspector.storage.models import Finding


class _FindingView:
    """Stable identity for graph caches, with only graph-owned mutations retained."""

    __slots__ = ("reader", "index", "cluster_id", "correlation_ids")

    def __init__(self, reader: AnalysisFindingReader, index: int) -> None:
        self.reader = reader
        self.index = index
        self.cluster_id: str | None = None
        self.correlation_ids: list[str] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self.reader.get(self.index), name)


def transform_journal(
    source: JournalFindings,
    transform: Callable[[Finding], object],
) -> JournalFindings:
    """Apply an in-place row transformation and return its independent generation.

    A failing transform leaves the source and all published checkpoints intact.
    Journal publication bounds the write buffer and preserves excluded fields
    and verified provenance under the existing native record codec.
    """
    if type(source) is not JournalFindings:
        raise TypeError("journal transformation requires native journal findings")

    def transformed() -> Iterator[Finding]:
        for finding in source:
            transform(finding)
            yield finding

    result = JournalFindings(source.journal, derived=True)
    result.extend(transformed())
    return result


def correlate_journal(
    correlator: Correlator,
    source: JournalFindings,
) -> tuple[CorrelationGraph, JournalFindings]:
    """Run the unchanged graph passes on stable, lazily loaded record views."""
    if type(correlator) is not Correlator or type(source) is not JournalFindings:
        raise TypeError("journal correlation requires native collaborators")

    with AnalysisFindingReader(source) as reader:
        views = [_FindingView(reader, index) for index in range(len(source))]

        def compare(left: _FindingView, right: _FindingView) -> int:
            # sorted(key=semantic_tuple) keeps every serialized metadata key
            # alive. Compare two exact native keys at a time instead; Timsort
            # retains only the small view/key wrappers and remains stable.
            left_key = correlator._finding_sort_key(reader.get(left.index))
            right_key = correlator._finding_sort_key(reader.get(right.index))
            return (left_key > right_key) - (left_key < right_key)

        ordered = sorted(views, key=cmp_to_key(compare))
        graph = correlator._correlate_ordered(cast(list[Finding], ordered))
        # The source-order views carry the pending mutations. The second
        # pointer array is no longer needed during journal publication.
        del ordered

    def updated() -> Iterator[Finding]:
        for finding, view in zip(source, views, strict=True):
            finding.cluster_id = view.cluster_id
            finding.correlation_ids = view.correlation_ids
            yield finding

    result = JournalFindings(source.journal, derived=True)
    result.extend(updated())
    return graph, result
