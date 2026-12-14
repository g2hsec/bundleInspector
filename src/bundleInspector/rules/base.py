"""
Base classes for rule engine.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from array import array
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    IntermediateRepresentation,
    Severity,
)

if TYPE_CHECKING:
    from bundleInspector.core.secret_suppression_canary import (
        SecretSuppressionCanaryRequestV1,
    )
    from bundleInspector.core.semantic_sarg import SargMaterialization
    from bundleInspector.rules.module_exports import ModuleExportFacts


@dataclass
class AnalysisContext:
    """Context for rule analysis."""

    file_url: str
    file_hash: str
    source_content: str
    is_first_party: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)
    # Explicit request-local activation boundary. It is never copied into Finding metadata or any
    # report wire; None is the byte/semantic-identical legacy path.
    secret_suppression_canary: SecretSuppressionCanaryRequestV1 | None = field(
        default=None,
        repr=False,
        compare=False,
    )
    canary_report_id: str | None = field(default=None, repr=False, compare=False)
    canary_report_revision: str | None = field(default=None, repr=False, compare=False)
    semantic_sarg_materialization: SargMaterialization | None = field(
        default=None,
        repr=False,
        compare=False,
    )
    # Bundler module exports of this input and the endpoint rewrites waiting for the linker
    # (`rules.module_exports`); built on first use, never part of Finding metadata.
    module_export_facts: ModuleExportFacts | None = field(
        default=None,
        repr=False,
        compare=False,
    )

    def get_snippet(
        self,
        line: int,
        context_lines: int = 3,
        *,
        column: int | None = None,
    ) -> tuple[str, tuple[int, int]]:
        """
        Get code snippet around a line.

        Args:
            line: Target line (1-indexed)
            context_lines: Number of context lines before/after

        Returns:
            (snippet, (start_line, end_line))
        """
        lines = self._snippet_lines()
        start = max(0, line - context_lines - 1)
        end = min(len(lines), line + context_lines)
        return self.get_snippet_window(start + 1, end, line=line, column=column), (start + 1, end)

    def _snippet_start(self, line: int, column: int | None) -> tuple[int, int]:
        """Window start in Python characters and in the parser's own column units."""
        lines = self._snippet_lines()
        if column is None or not 1 <= line <= len(lines) or len(lines[line - 1]) <= 500:
            return 0, 0
        raw = lines[line - 1]
        if not getattr(self, "_snippet_utf16", False) or raw.isascii():
            start = max(0, min(column, len(raw)) - 200)
            return start, start
        cache: tuple[list[str], dict[int, array[int]]] | None = self.__dict__.get("_snippet_astral")
        if cache is None or cache[0] is not lines:
            cache = self.__dict__["_snippet_astral"] = (lines, {})
        if line not in cache[1]:
            cache[1][line] = array("I", (i for i, c in enumerate(raw) if ord(c) > 0xFFFF))
        astral = cache[1][line]

        def units(index: int) -> int:
            return index + bisect_left(astral, index)

        focus = min(len(raw), bisect_left(range(len(raw) + 1), column, key=units))
        start = max(0, focus - 200)
        return start, units(start)

    def snippet_column_offset(self, line: int, column: int | None) -> int:
        """First source column shown on the matching line, before the display ellipsis."""
        return self._snippet_start(line, column)[1]

    def snippet_uses_utf16(self, line: int, column: int | None) -> bool:
        return bool(getattr(self, "_snippet_utf16", False) and self.snippet_column_offset(line, column)
                    and not self._snippet_lines()[line - 1].isascii())

    def get_snippet_window(
        self, start_line: int, end_line: int, *, line: int = 0, column: int | None = None,
    ) -> str:
        """The capped snippet text of lines ``start_line..end_line`` (1-indexed, inclusive)."""
        lines = self._snippet_lines()
        offset, _ = self._snippet_start(line, column)
        window = []
        for number in range(max(1, start_line), min(len(lines), end_line) + 1):
            raw = lines[number - 1]
            start = offset if number == line else 0
            prefix = "…" if start else ""
            suffix = "..." if len(raw) > start + 500 else ""
            window.append(prefix + raw[start:start + 500] + suffix)
        return "\n".join(window)

    def _snippet_lines(self) -> list[str]:
        # Cache the line split on the context: get_snippet runs once per finding with the same
        # source_content, so splitting per call is O(findings x file-size) -> quadratic on a
        # single-line minified bundle (thousands of findings each re-splitting the whole file).
        cache = self.__dict__.get("_snippet_lines_cache")
        if cache is None or cache[0] is not self.source_content:
            cache = (self.source_content, self.source_content.split("\n"))
            self.__dict__["_snippet_lines_cache"] = cache
        lines: list[str] = cache[1]
        return lines


@dataclass
class RuleResult:
    """Result from a single rule match."""

    rule_id: str
    category: Category
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    extracted_value: str
    value_type: str
    line: int
    column: int
    ast_node_type: str = ""
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    # Optional: anchor the code SNIPPET on a different line than `line` (which stays the finding
    # location + detection-gate signature). Used when the vulnerable expression sits deep inside a
    # multi-line construct (e.g. `${x}` far below a template-literal's start), so the snippet shows
    # the actual value instead of the construct's opening line. Snippet is not in the gate signature.
    snippet_line: int | None = None


class BaseRule(ABC):
    """Abstract base class for detection rules."""

    # Rule metadata (override in subclasses)
    id: str = "base"
    name: str = "Base Rule"
    description: str = ""
    category: Category = Category.ENDPOINT
    severity: Severity = Severity.INFO
    enabled: bool = True

    @abstractmethod
    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """
        Match rule against IR.

        Args:
            ir: Intermediate representation of the JS file
            context: Analysis context

        Yields:
            RuleResult for each match
        """
        pass

    def to_finding(
        self,
        result: RuleResult,
        context: AnalysisContext,
    ) -> Finding:
        """
        Convert RuleResult to Finding.

        Args:
            result: Rule match result
            context: Analysis context

        Returns:
            Finding
        """
        line = result.snippet_line if result.snippet_line is not None else result.line
        column = result.column if line == result.line else None
        snippet, (start, end) = context.get_snippet(line, column=column)

        evidence = Evidence(
            file_url=context.file_url,
            file_hash=context.file_hash,
            line=result.line,
            column=result.column,
            snippet=snippet,
            snippet_lines=(start, end),
            snippet_column_offset=context.snippet_column_offset(line, column),
            snippet_column_utf16=context.snippet_uses_utf16(line, column),
            ast_node_type=result.ast_node_type,
        )

        # Merge is_first_party from context into metadata for scoring
        metadata = dict(result.metadata)
        metadata["is_first_party"] = context.is_first_party

        return Finding(
            rule_id=result.rule_id,
            category=result.category,
            severity=result.severity,
            confidence=result.confidence,
            title=result.title,
            description=result.description,
            evidence=evidence,
            extracted_value=result.extracted_value,
            value_type=result.value_type,
            tags=result.tags,
            metadata=metadata,
        )
