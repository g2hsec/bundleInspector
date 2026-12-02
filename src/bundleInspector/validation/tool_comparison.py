"""Offline declaration preflight for separately scoped external-tool comparisons.

Fingerprints bind declarations; they do not attest the referenced artifacts,
independent labels, adapter correctness, or measurements. This module never runs
a tool and cannot emit a statistical pass, superiority claim, or execution grant.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator

Digest = Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{64}$")]
Code = Annotated[StrictStr, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}$")]
PositiveInt = Annotated[StrictInt, Field(gt=0, le=2**53 - 1)]
NonnegativeInt = Annotated[StrictInt, Field(ge=0, le=2**53 - 1)]
Lane = Literal["B-URL", "B-SECRET", "B-COLLECT", "B-FULL"]
Profile = Literal[
    "cold-application", "cold-browser", "warm-parse-cache", "resume-after-interruption",
]
Tool = Literal[
    "bundleinspector", "jsfinder", "linkfinder", "jsluice", "secretfinder", "trufflehog",
    "katana", "composite",
]
Mode = Literal["static-candidates", "collection-standard", "collection-headless", "full-pipeline"]

MAX_MANIFEST_BYTES = 1024 * 1024
REPOSITORIES = {
    "bundleinspector": "g2hsec/bundleInspector",
    "jsfinder": "Threezh1/JSFinder",
    "linkfinder": "GerbenJavado/LinkFinder",
    "jsluice": "BishopFox/jsluice",
    "secretfinder": "m4ll0k/SecretFinder",
    "trufflehog": "trufflesecurity/trufflehog",
    "katana": "projectdiscovery/katana",
}
COMPARATORS = {
    "B-URL": {"jsfinder", "linkfinder", "jsluice"},
    "B-SECRET": {"secretfinder", "trufflehog"},
    "B-COLLECT": {"katana"},
    "B-FULL": {"composite"},
}
LANE_METRICS = {
    "B-URL": (
        "endpoint_precision", "endpoint_recall", "source_location_accuracy",
        "request_method_accuracy", "request_parameter_accuracy", "wall_time", "process_tree_memory",
    ),
    "B-SECRET": (
        "provider_precision", "provider_recall", "public_config_false_positives",
        "wall_time", "process_tree_memory",
    ),
    "B-COLLECT": (
        "discovery_coverage", "collected_bytes", "asset_coverage", "late_script_coverage",
        "request_count", "wall_time", "process_tree_memory",
    ),
    "B-FULL": (
        "completeness", "semantic_evidence", "privacy", "persistence", "render",
        "wall_time", "process_tree_memory",
    ),
}
_METRICS = frozenset(metric for metrics in LANE_METRICS.values() for metric in metrics)


class _ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")


class ComparisonBudgetV1(_ClosedModel):
    wall_time_ms: PositiveInt
    process_tree_memory_bytes: PositiveInt
    request_limit: NonnegativeInt


class ComparisonAdapterV1(_ClosedModel):
    """Pinned adapter and independent synthetic-fixture references, never a pass flag."""

    revision: Code
    implementation_sha256: Digest
    synthetic_fixture_manifest_sha256: Digest
    validation_receipt_sha256: Digest


class ComparisonRunContractV1(_ClosedModel):
    input_manifest_sha256: Digest
    work_contract_sha256: Digest
    environment_sha256: Digest
    profile: Profile
    budget: ComparisonBudgetV1


class ComparisonToolV1(_ClosedModel):
    tool: Tool
    repository: Code
    revision: Code
    artifact_sha256: Digest
    dependency_manifest_sha256: Digest
    flags_manifest_sha256: Digest
    mode: Mode
    credential_verification: Literal["disabled", "not_applicable"]
    input_adapter: ComparisonAdapterV1
    output_adapter: ComparisonAdapterV1
    run: ComparisonRunContractV1
    reported_metrics: Annotated[tuple[Code, ...], Field(max_length=32)]

    @model_validator(mode="after")
    def validate_tool(self) -> ComparisonToolV1:
        if self.tool in REPOSITORIES and self.repository != REPOSITORIES[self.tool]:
            raise ValueError("tool_repository_identity_mismatch")
        if len(set(self.reported_metrics)) != len(self.reported_metrics):
            raise ValueError("duplicate_reported_metric")
        if not set(self.reported_metrics) <= _METRICS:
            raise ValueError("unsupported_metric_identifier")
        return self


class ToolComparisonManifestV1(_ClosedModel):
    schema_revision: Literal["tool-comparison-manifest-v1"]
    comparison_id: Code
    evidence_kind: Literal["synthetic", "declared"]
    lane: Lane
    cohort_id: Code
    input_kind: Literal["local-bytes", "deterministic-loopback"]
    allowed_trace_sha256: Digest | None
    oracle_manifest_sha256: Digest
    sample_protocol_sha256: Digest
    label_population: Literal["development_visible", "independent_declared", "unassessed"]
    independence_review_sha256: Digest | None
    candidate: ComparisonToolV1
    comparator: ComparisonToolV1

    @model_validator(mode="after")
    def validate_comparison(self) -> ToolComparisonManifestV1:
        if self.candidate.tool != "bundleinspector":
            raise ValueError("candidate_must_be_bundleinspector")
        if self.comparator.tool not in COMPARATORS[self.lane]:
            raise ValueError("comparator_not_in_declared_lane")
        if self.candidate.run != self.comparator.run:
            raise ValueError("comparison_run_contract_mismatch")
        if self.candidate.mode != self.comparator.mode:
            raise ValueError("comparison_tool_mode_mismatch")
        mode = self.candidate.mode
        run = self.candidate.run
        if self.lane in {"B-URL", "B-SECRET"}:
            if self.input_kind != "local-bytes" or mode != "static-candidates":
                raise ValueError("static_lane_requires_local_candidates")
            if run.profile not in {"cold-application", "warm-parse-cache"}:
                raise ValueError("invalid_static_lane_profile")
        elif self.lane == "B-COLLECT":
            if self.input_kind != "deterministic-loopback":
                raise ValueError("collection_requires_deterministic_loopback")
            if mode not in {"collection-standard", "collection-headless"}:
                raise ValueError("invalid_collection_mode")
            expected_profile = "cold-browser" if mode == "collection-headless" else "cold-application"
            if run.profile != expected_profile:
                raise ValueError("collection_profile_mode_mismatch")
        elif mode != "full-pipeline":
            raise ValueError("full_lane_requires_full_pipeline")
        if self.lane == "B-SECRET" and any(
            side.credential_verification != "disabled" for side in (self.candidate, self.comparator)
        ):
            raise ValueError("secret_lane_requires_verification_disabled")
        if self.input_kind == "local-bytes":
            if run.budget.request_limit != 0 or self.allowed_trace_sha256 is not None:
                raise ValueError("local_lane_must_not_allow_network_trace")
        elif self.allowed_trace_sha256 is None or run.budget.request_limit == 0:
            raise ValueError("loopback_lane_requires_trace_and_request_budget")
        if self.label_population == "independent_declared" and self.independence_review_sha256 is None:
            raise ValueError("independent_label_declaration_requires_review_reference")
        return self


def canonical_manifest_bytes(manifest: ToolComparisonManifestV1) -> bytes:
    validated = ToolComparisonManifestV1.model_validate(manifest)
    return json.dumps(
        validated.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("ascii")


def comparison_preflight(manifest: ToolComparisonManifestV1 | dict) -> dict:
    """Check declarations and disclose missing support without deriving measured outcomes."""
    manifest = ToolComparisonManifestV1.model_validate(manifest)
    required = set(LANE_METRICS[manifest.lane])
    unsupported = {
        name: sorted(required - set(side.reported_metrics))
        for name, side in (("candidate", manifest.candidate), ("comparator", manifest.comparator))
    }
    missing_support = any(unsupported.values())
    run = manifest.candidate.run
    scope = (
        f"{manifest.candidate.tool}@{manifest.candidate.revision} versus "
        f"{manifest.comparator.repository}@{manifest.comparator.revision}; "
        f"{manifest.lane}; {manifest.cohort_id}; {run.environment_sha256}; {run.profile}"
    )
    blockers = ["ARTIFACT_REFERENCES_UNVERIFIED", "MEASUREMENTS_NOT_ASSESSED", "QUALITY_NOT_ASSESSED"]
    if manifest.evidence_kind == "synthetic":
        blockers.append("SYNTHETIC_DECLARATIONS_ONLY")
    if manifest.label_population != "independent_declared":
        blockers.append("INDEPENDENT_LABELS_NOT_DECLARED")
    else:
        blockers.append("LABEL_INDEPENDENCE_NOT_ATTESTED")
    if missing_support:
        blockers.append("REQUIRED_METRICS_UNSUPPORTED")
    return {
        "schema_revision": "tool-comparison-preflight-v1",
        "manifest_sha256": hashlib.sha256(canonical_manifest_bytes(manifest)).hexdigest(),
        "comparison_id": manifest.comparison_id,
        "declaration_status": "VALID",
        "claim_status": "UNSUPPORTED" if missing_support else "INCONCLUSIVE",
        "claim_scope": scope,
        "claim": f"No comparative performance or quality conclusion is available for {scope}.",
        "required_metrics": list(LANE_METRICS[manifest.lane]),
        "unsupported_metrics": unsupported,
        "blockers": blockers,
        "measurement_status": "NOT_ASSESSED",
        "quality_status": "NOT_ASSESSED",
        "execution_authorized": False,
        "release_approved": False,
    }


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_manifest_key")
        result[key] = value
    return result


def load_comparison_manifest(path: Path) -> ToolComparisonManifestV1:
    with path.open("rb") as source:
        data = source.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError("comparison_manifest_size_limit")
    document = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    return ToolComparisonManifestV1.model_validate(document)
