"""RED locks for bounded, explicitly lossy analysis-manifest rule registries."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract import AnalysisKind, AnalysisManifest
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_KEY = b"m" * 32
_OUTPUT_TARGET_BYTES = 96 * 1024


def _report(rule_ids: list[str]) -> Report:
    evidence = Evidence(
        file_url="https://example.test/app.js",
        file_hash="a" * 64,
        line=1,
    )
    return Report(
        id="report-manifest-budget",
        job_id="job-manifest-budget",
        findings=[
            Finding(
                id=f"finding-{index:04d}",
                rule_id=rule_id,
                category=Category.ENDPOINT,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=evidence,
                extracted_value="",
                masked_value="",
            )
            for index, rule_id in enumerate(rule_ids)
        ],
    )


def _manifest(rule_ids: list[str]) -> AnalysisManifest:
    return PrivilegedAnalysisProjector(_KEY).build_manifest(
        _report(rule_ids),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-manifest-budget",
    )


def test_manifest_contract_requires_exact_rule_registry_loss_accounting() -> None:
    schema = AnalysisManifest.model_json_schema()["properties"]

    assert schema["rule_identities"]["maxItems"] == 1_000
    assert schema["rule_identities_total"]["minimum"] == 0
    assert schema["rule_identities_truncated"]["default"] is False

    payload = _manifest(["rule-a"]).model_dump(mode="json")
    payload["rule_identities_total"] = 2
    payload["rule_identities_truncated"] = False
    with pytest.raises(ValidationError):
        AnalysisManifest.model_validate(payload)


def test_manifest_projects_count_bounded_largest_prefix_and_rebound_ref() -> None:
    rule_ids = [f"rule-{index:04d}-" + "x" * 90 for index in range(1_001)]
    projector = PrivilegedAnalysisProjector(_KEY)
    manifest = projector.build_manifest(
        _report(rule_ids),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-manifest-budget",
    )

    assert manifest.rule_identities_total == len(rule_ids)
    assert manifest.rule_identities_truncated is True
    assert 0 < len(manifest.rule_identities) <= 1_000
    assert manifest.rule_identities == tuple(sorted(rule_ids)[: len(manifest.rule_identities)])
    assert len(canonical_json_bytes(manifest.model_dump(mode="json"))) <= _OUTPUT_TARGET_BYTES
    assert projector.bind_analysis_manifest(manifest) == manifest


def test_manifest_high_byte_rule_ids_use_the_same_canonical_byte_target() -> None:
    rule_ids = [f"rule-{index:04d}-" + "\u754c" * 90 for index in range(400)]
    manifest = _manifest(rule_ids)

    assert manifest.rule_identities_total == len(rule_ids)
    assert manifest.rule_identities_truncated is True
    assert 0 < len(manifest.rule_identities) < len(rule_ids)
    assert len(canonical_json_bytes(manifest.model_dump(mode="json"))) <= _OUTPUT_TARGET_BYTES
