"""Findings of two runs side by side: ids are new on every run, what they point at is not."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from bundleInspector.storage.models import Finding


def comparable_metadata(finding: Finding, findings: Iterable[Finding]) -> dict[str, Any]:
    """The finding's metadata with the reference to its file's values named by what it refers to."""
    metadata = finding.model_dump(mode="json", include={"metadata"})["metadata"]
    reference = metadata.get("file_metadata_ref")
    if reference is not None:
        carrier = next(item for item in findings if item.id == reference)
        assert "file_metadata_ref" not in carrier.metadata
        assert (carrier.evidence.file_url, carrier.evidence.file_hash) == (
            finding.evidence.file_url, finding.evidence.file_hash,
        )
        metadata["file_metadata_ref"] = [carrier.rule_id, carrier.extracted_value, carrier.evidence.line]
    return metadata
