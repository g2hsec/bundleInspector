"""
Base classes for rule engine.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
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

    def get_snippet(
        self,
        line: int,
        context_lines: int = 3,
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
        return self._capped_snippet(lines[start:end]), (start + 1, end)

    def get_snippet_window(self, start_line: int, end_line: int) -> str:
        """The capped snippet text of lines ``start_line..end_line`` (1-indexed, inclusive)."""
        lines = self._snippet_lines()
        return self._capped_snippet(lines[max(0, start_line - 1):max(0, end_line)])

    @staticmethod
    def _capped_snippet(lines: list[str]) -> str:
        # Cap per-line length: a minified single-line bundle is ONE multi-MB "line", so an
        # uncapped snippet is the entire file -- copied into EVERY finding's evidence, that is
        # O(findings x file-size) memory that OOMs the scan (thousands of findings x MBs).
        _MAX_SNIPPET_LINE = 500
        snippet_lines = [
            ln if len(ln) <= _MAX_SNIPPET_LINE else ln[:_MAX_SNIPPET_LINE] + "..."
            for ln in lines
        ]
        return "\n".join(snippet_lines)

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
        snippet, (start, end) = context.get_snippet(
            result.snippet_line if result.snippet_line is not None else result.line
        )

        evidence = Evidence(
            file_url=context.file_url,
            file_hash=context.file_hash,
            line=result.line,
            column=result.column,
            snippet=snippet,
            snippet_lines=(start, end),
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
