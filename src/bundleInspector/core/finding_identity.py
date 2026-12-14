"""Stable, content-derived identities of a finding.

One definition serves every consumer that must recognize "the same finding" across runs or
reports: the SARIF ``partialFingerprints`` (DQ-O16) and the multi-target report merge (F01 §9.3).
Both derive from what the finding *is* -- rule, location, value -- and never from its random id.
"""

from __future__ import annotations

import hashlib
from typing import Any

FindingMergeKey = tuple[str, str, str, int, int, str, str, str]


def stable_finding_fingerprint(finding: Any, rule_id: str | None = None) -> str:
    """Deterministic per-finding fingerprint from stable content (DQ-O16).

    ``rule_id`` is the rule identity the caller publishes (SARIF may publish a normalized one);
    by default the finding's own ``rule_id``.
    """
    evidence = getattr(finding, "evidence", None)
    key = "|".join(str(part) for part in (
        rule_id if rule_id is not None else getattr(finding, "rule_id", ""),
        getattr(evidence, "file_url", "") or "",
        getattr(evidence, "file_hash", "") or "",
        getattr(evidence, "line", 0) or 0,
        getattr(evidence, "column", 0) or 0,
        getattr(finding, "value_type", "") or "",
        getattr(finding, "extracted_value", "") or "",
    ))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def finding_merge_key(finding: Any) -> FindingMergeKey:
    """The identity two reports' findings are merged on (F01 §9.3).

    The fingerprint's fields plus the request method a finding records, so one endpoint called
    with GET and with POST stays two findings.
    """
    evidence = getattr(finding, "evidence", None)
    metadata = getattr(finding, "metadata", None)
    method = metadata.get("method") if isinstance(metadata, dict) else None
    return (
        str(getattr(finding, "rule_id", "") or ""),
        str(getattr(evidence, "file_url", "") or ""),
        str(getattr(evidence, "file_hash", "") or ""),
        int(getattr(evidence, "line", 0) or 0),
        int(getattr(evidence, "column", 0) or 0),
        str(getattr(finding, "value_type", "") or ""),
        str(getattr(finding, "extracted_value", "") or ""),
        method if isinstance(method, str) else "",
    )


__all__ = ["FindingMergeKey", "finding_merge_key", "stable_finding_fingerprint"]
