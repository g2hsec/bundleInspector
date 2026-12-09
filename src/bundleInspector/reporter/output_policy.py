"""Private CLI presentation policy, applied before report sanitization.

The ordinary CLI owns its deep copies. The native spool preparer uses a shallow
per-record view only while copying that record into its sole sanitizer snapshot.
Neither operation changes the caller's report or grants source authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from bundleInspector.core.triage import finding_effective_risk_tier, finding_effective_severity
from bundleInspector.storage.models import Finding

_SEVERITIES = ("info", "low", "medium", "high", "critical")
_TIERS = ("P0", "P1", "P2", "P3")


def _crop_snippet(
    text: str, bounds: tuple[int, int], line: int, context: int,
) -> tuple[str, tuple[int, int]]:
    if not text:
        return "", bounds
    lines = text.split("\n")
    first = bounds[0] if bounds and bounds[0] > 0 else max(1, line - (len(lines) // 2))
    start = max(first, line - context)
    end = min(first + len(lines) - 1, line + context)
    return "\n".join(lines[start - first:end - first + 1]), (start, end)


@dataclass(frozen=True)
class _OutputPolicy:
    severity_floor: int
    tier_ceiling: int
    include_snippets: bool
    snippet_context_lines: int
    include_ast: bool

    @classmethod
    def from_output(cls, output: Any) -> _OutputPolicy:
        minimum = str(getattr(output, "min_severity", "info") or "info").lower()
        tier = str(getattr(output, "min_risk_tier", "P3") or "P3").upper()
        return cls(
            _SEVERITIES.index(minimum) if minimum in _SEVERITIES else 0,
            _TIERS.index(tier) if tier in _TIERS else len(_TIERS) - 1,
            output.include_snippets, output.snippet_context_lines, output.include_ast,
        )

    @property
    def passthrough(self) -> bool:
        return (
            self.severity_floor == 0 and self.tier_ceiling == len(_TIERS) - 1
            and self.include_snippets and self.snippet_context_lines == 3 and self.include_ast
        )

    def keeps(self, finding: Finding) -> bool:
        severity = finding_effective_severity(finding)
        if severity not in _SEVERITIES or _SEVERITIES.index(severity) < self.severity_floor:
            return False
        tier = finding_effective_risk_tier(finding)
        return tier not in _TIERS or _TIERS.index(tier) <= self.tier_ceiling

    def transform(self, finding: Finding) -> None:
        """Apply the established content transform to an independently owned record."""
        if not self.include_snippets:
            finding.evidence.snippet = ""
            finding.evidence.snippet_lines = (0, 0)
            finding.evidence.snippet_column_offset = 0
            finding.evidence.snippet_column_utf16 = False
            for key in ("matched_text", "original_snippet", "original_snippet_lines"):
                finding.metadata.pop(key, None)
            decoded = finding.metadata.get("decoded_payload")
            if isinstance(decoded, dict):
                finding.metadata["decoded_payload"] = {
                    key: value for key, value in decoded.items() if key not in {"decoded_snippet", "snippet_start"}
                }
        else:
            snippet, bounds = _crop_snippet(
                finding.evidence.snippet, finding.evidence.snippet_lines,
                finding.evidence.line, self.snippet_context_lines,
            )
            finding.evidence.snippet = snippet
            finding.evidence.snippet_lines = bounds
            if not snippet or not bounds[0] <= finding.evidence.line <= bounds[1]:
                finding.evidence.snippet_column_offset = 0
                finding.evidence.snippet_column_utf16 = False
            original = finding.metadata.get("original_snippet")
            original_bounds = finding.metadata.get("original_snippet_lines")
            if isinstance(original, str) and isinstance(original_bounds, (list, tuple)):
                original_line = finding.evidence.original_line or finding.evidence.line
                cropped, cropped_bounds = _crop_snippet(
                    original, (int(original_bounds[0]), int(original_bounds[1])),
                    original_line, self.snippet_context_lines,
                )
                finding.metadata["original_snippet"] = cropped
                finding.metadata["original_snippet_lines"] = list(cropped_bounds)
        if not self.include_ast:
            finding.evidence.ast_node_type = ""
            finding.metadata.pop("ast_path", None)

    def project_finding(self, finding: Finding) -> Finding:
        """Borrow untouched fields only until one native sanitizer snapshot is made."""
        projected = finding.model_copy(update={
            "evidence": finding.evidence.model_copy(),
            "metadata": dict(finding.metadata),
        })
        self.transform(projected)
        return projected
