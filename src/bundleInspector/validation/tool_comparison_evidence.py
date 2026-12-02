"""Bounded local evidence ingestion for the external-tool comparison lanes.

Hash verification and fixture replay establish artifact consistency. Optional
operator-trusted signatures authenticate execution and review witnesses; the
validator does not independently establish the truth of their factual assertions.
"""

from __future__ import annotations

import hashlib
import json
import stat
from collections import Counter
from collections.abc import Callable, Collection, Hashable, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import Annotated, Literal, Protocol, TypeVar, cast

from pydantic import BaseModel, Field, StrictBool, StrictStr, model_validator

from bundleInspector.validation import tool_collection_adapters as collection_adapters
from bundleInspector.validation import tool_input_adapters as input_adapters
from bundleInspector.validation import tool_secret_adapters as secret_adapters
from bundleInspector.validation.tool_comparison import (
    Code,
    ComparisonToolV1,
    Digest,
    Lane,
    NonnegativeInt,
    ToolComparisonManifestV1,
    _ClosedModel,
    canonical_manifest_bytes,
    comparison_preflight,
)
from bundleInspector.validation.tool_comparison_attestation import (
    ComparisonAttestationStatementV1,
    ComparisonAttestationsV1,
    ComparisonTrustPolicyV1,
    verify_comparison_attestations,
)
from bundleInspector.validation.tool_comparison_statistics import (
    COLLECTION_COVERAGE_METRICS,
    ComparisonObservation,
    ComparisonOpportunities,
    ComparisonRow,
    ComparisonStatisticsProtocolV1,
    assess_comparison_statistics,
)
from bundleInspector.validation.tool_lane_metrics import (
    CollectionOracleLabelV1,
    SecretOracleLabelV1,
    assess_collection_metrics,
    assess_secret_metrics,
)
from bundleInspector.validation.tool_output_adapters import (
    JSLUICE_ADAPTER,
    JSLUICE_REVISION,
    MAX_OUTPUT_BYTES,
    NATIVE_ADAPTER,
    AdaptedEndpoints,
    EndpointLocationV1,
    EndpointRecordV1,
    JSLuiceFlagsV1,
    Text,
    adapt_jsluice_urls,
    adapt_native_endpoints,
    adapter_implementation_sha256,
    strict_json,
)
from bundleInspector.validation.tool_url_text_adapters import (
    LINKFINDER_ADAPTER,
    LINKFINDER_REVISION,
    LinkFinderFlagsV1,
    adapt_linkfinder_urls,
    linkfinder_adapter_implementation_sha256,
)

MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES = 256 * 1024 * 1024
Side = Literal["candidate", "comparator"]
AttemptStatus = Literal[
    "completed", "failed", "timeout", "oom", "cancelled", "unsupported", "censored",
]
_ModelT = TypeVar("_ModelT", bound=BaseModel)
_AdaptedT = TypeVar("_AdaptedT", covariant=True)
_Adapted = AdaptedEndpoints | secret_adapters.AdaptedSecrets | collection_adapters.AdaptedCollection
_Adapter = Callable[[bytes, dict[str, str]], _Adapted]


class _FlaggedAdapter(Protocol[_AdaptedT]):
    def __call__(self, data: bytes, sources: dict[str, str], /, *, flags: object) -> _AdaptedT: ...


def _canonical(value: object) -> bytes:
    if isinstance(value, _ClosedModel):
        value = value.model_dump(mode="json")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def evidence_digest(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


class InputFileV1(_ClosedModel):
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    sha256: Digest


class InputSampleV1(_ClosedModel):
    sample_id: Code
    group_id: Code
    files: Annotated[tuple[InputFileV1, ...], Field(min_length=1, max_length=256)]

    @model_validator(mode="after")
    def unique_files(self) -> InputSampleV1:
        if len({item.filename for item in self.files}) != len(self.files):
            raise ValueError("duplicate_input_filename")
        return self


class InputManifestV1(_ClosedModel):
    schema_revision: Literal["comparison-inputs-v1"]
    samples: Annotated[tuple[InputSampleV1, ...], Field(min_length=1, max_length=2048)]


class ScheduledPairV1(_ClosedModel):
    pair_id: Code
    sample_id: Code
    phase: Literal["measured", "warmup"] = "measured"
    execution_order: Literal["candidate-first", "comparator-first"] | None = None


class SampleProtocolV1(_ClosedModel):
    schema_revision: Literal["comparison-sample-protocol-v1"]
    lane: Lane
    cohort_id: Code
    input_manifest_sha256: Digest
    # Every repeat/retry must be frozen as its own pair; no best-attempt selection.
    pairs: Annotated[tuple[ScheduledPairV1, ...], Field(min_length=1, max_length=4096)]
    statistics: ComparisonStatisticsProtocolV1 | None = None


class ComparisonAttemptV1(_ClosedModel):
    pair_id: Code
    side: Side
    tool_contract_sha256: Digest
    status: AttemptStatus
    reason_code: Code | None
    output_sha256: Digest | None
    observation_sha256: Digest | None

    @model_validator(mode="after")
    def terminal_evidence(self) -> ComparisonAttemptV1:
        if self.status == "completed" and (self.output_sha256 is None or self.reason_code is not None):
            raise ValueError("completed_attempt_requires_output_without_failure_reason")
        if self.status != "completed" and self.reason_code is None:
            raise ValueError("noncompleted_attempt_requires_reason")
        return self


class ComparisonEvidenceV1(_ClosedModel):
    schema_revision: Literal["tool-comparison-evidence-v1"]
    manifest_sha256: Digest
    attempts: Annotated[tuple[ComparisonAttemptV1, ...], Field(min_length=2, max_length=8192)]


class AttemptObservationV1(_ClosedModel):
    schema_revision: Literal["comparison-observation-v1"]
    pair_id: Code
    side: Side
    tool_contract_sha256: Digest
    status: AttemptStatus
    wall_time_ms: NonnegativeInt | None
    process_tree_memory_peak_bytes: NonnegativeInt | None
    wall_time_censored: StrictBool
    process_tree_sampling_complete: StrictBool
    observer_artifact_sha256: Digest

    @model_validator(mode="after")
    def observed_values(self) -> AttemptObservationV1:
        if self.status in {"timeout", "censored"} and not self.wall_time_censored:
            raise ValueError("censored_attempt_requires_censored_observation")
        if self.process_tree_sampling_complete and self.process_tree_memory_peak_bytes is None:
            raise ValueError("complete_memory_observation_requires_value")
        return self


class OracleLabelV1(_ClosedModel):
    sample_id: Code
    source_sha256: Digest
    url: Annotated[StrictStr, Field(min_length=1, max_length=16_384)]
    semantic_kind: Literal["request_candidate", "navigation_candidate", "literal_candidate"]
    is_endpoint: StrictBool
    method: Text | None = None
    query_parameters: Annotated[tuple[Text, ...], Field(max_length=2048)] | None = None
    body_parameters: Annotated[tuple[Text, ...], Field(max_length=2048)] | None = None
    source_location: EndpointLocationV1 | None = None

    @model_validator(mode="after")
    def explicit_annotations(self) -> OracleLabelV1:
        if not self.is_endpoint and any(value is not None for value in (
            self.method, self.query_parameters, self.body_parameters, self.source_location,
        )):
            raise ValueError("negative_endpoint_label_has_positive_annotations")
        if self.semantic_kind != "request_candidate" and any(value is not None for value in (
            self.method, self.query_parameters, self.body_parameters,
        )):
            raise ValueError("request_annotations_require_request_candidate")
        for names in (self.query_parameters, self.body_parameters):
            if names is not None and len(names) != len(set(names)):
                raise ValueError("duplicate_oracle_parameter_name")
        if self.method == "":
            raise ValueError("empty_oracle_method")
        return self

    def key(self) -> tuple[str, str, str]:
        return self.source_sha256, self.semantic_kind, self.url


class URLOracleV1(_ClosedModel):
    schema_revision: Literal["comparison-url-oracle-v1"]
    input_manifest_sha256: Digest
    label_population: Literal["development_visible", "independent_declared", "unassessed"]
    author_ids: Annotated[tuple[Code, ...], Field(min_length=1, max_length=32)]
    labels: Annotated[tuple[OracleLabelV1, ...], Field(max_length=40_000)]


class SecretOracleV1(_ClosedModel):
    schema_revision: Literal["comparison-secret-oracle-v1"]
    input_manifest_sha256: Digest
    label_population: Literal["development_visible", "independent_declared", "unassessed"]
    author_ids: Annotated[tuple[Code, ...], Field(min_length=1, max_length=32)]
    labels: Annotated[tuple[SecretOracleLabelV1, ...], Field(max_length=40_000)]


class CollectionOracleV1(_ClosedModel):
    schema_revision: Literal["comparison-collection-oracle-v1"]
    input_manifest_sha256: Digest
    label_population: Literal["development_visible", "independent_declared", "unassessed"]
    author_ids: Annotated[tuple[Code, ...], Field(min_length=1, max_length=32)]
    labels: Annotated[tuple[CollectionOracleLabelV1, ...], Field(max_length=40_000)]


_OracleLabel = OracleLabelV1 | SecretOracleLabelV1 | CollectionOracleLabelV1
_Oracle = URLOracleV1 | SecretOracleV1 | CollectionOracleV1


class IndependenceReviewV1(_ClosedModel):
    schema_revision: Literal["comparison-label-review-v1"]
    oracle_manifest_sha256: Digest
    input_manifest_sha256: Digest
    reviewer_ids: Annotated[tuple[Code, ...], Field(min_length=1, max_length=32)]
    tool_contributor_ids: Annotated[tuple[Code, ...], Field(max_length=64)]
    adapter_contributor_ids: Annotated[tuple[Code, ...], Field(max_length=64)]
    disposition: Literal["independent_declared", "development_visible", "unassessed"]


class AdapterFixtureCaseV1(_ClosedModel):
    sample_id: Code
    output_sha256: Digest
    expected_records_sha256: Digest


class AdapterFixturesV1(_ClosedModel):
    schema_revision: Literal["comparison-adapter-fixtures-v1"]
    adapter_revision: Code
    tool_revision: Code
    input_manifest_sha256: Digest
    cases: Annotated[tuple[AdapterFixtureCaseV1, ...], Field(min_length=1, max_length=64)]


class AdapterReceiptV1(_ClosedModel):
    schema_revision: Literal["comparison-adapter-receipt-v1"]
    adapter_revision: Code
    implementation_sha256: Digest
    fixture_manifest_sha256: Digest
    replay_result_sha256: Digest


class _Artifacts:
    def __init__(self, root: Path):
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("artifact_directory_required")
        self.verified: dict[str, int] = {}
        self.total = 0

    def read(self, digest: str, *, retain: bool = True, limit: int = MAX_ARTIFACT_BYTES) -> bytes:
        # Digests originate from closed validated models. No artifact-supplied path is followed.
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError("invalid_artifact_digest")
        path = self.root / (digest + ".artifact")
        if path.is_symlink() or path.resolve(strict=True).parent != self.root:
            raise ValueError("artifact_path_escape")
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("artifact_must_be_regular_file")
        chunks = []
        count = 0
        actual = hashlib.sha256()
        with path.open("rb") as source:
            while chunk := source.read(65536):
                count += len(chunk)
                if count > limit:
                    raise ValueError("artifact_size_limit")
                actual.update(chunk)
                if retain:
                    chunks.append(chunk)
        if actual.hexdigest() != digest:
            raise ValueError("artifact_digest_mismatch")
        if digest not in self.verified:
            self.total += count
            if self.total > MAX_TOTAL_ARTIFACT_BYTES:
                raise ValueError("artifact_pack_size_limit")
            self.verified[digest] = count
        return b"".join(chunks)

    def model(self, digest: str, model: type[_ModelT]) -> _ModelT:
        return model.model_validate(strict_json(self.read(digest, limit=MAX_EVIDENCE_BYTES)))


def load_comparison_evidence(path: Path) -> ComparisonEvidenceV1:
    with path.open("rb") as source:
        data = source.read(MAX_EVIDENCE_BYTES + 1)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError("comparison_evidence_size_limit")
    return ComparisonEvidenceV1.model_validate(strict_json(data))


def comparison_artifact_schemas() -> dict:
    """Expose the closed local document formats consumed by evidence validation."""
    return {model.__name__: model.model_json_schema() for model in (
        InputManifestV1, SampleProtocolV1, URLOracleV1, SecretOracleV1, CollectionOracleV1, IndependenceReviewV1,
        AdapterFixturesV1, AdapterReceiptV1, AttemptObservationV1,
        ComparisonTrustPolicyV1, ComparisonAttestationsV1, ComparisonAttestationStatementV1,
        input_adapters.InputAdapterFixturesV1,
        JSLuiceFlagsV1, LinkFinderFlagsV1, ComparisonStatisticsProtocolV1,
        secret_adapters.NativeSecretFlagsV1, secret_adapters.SecretFinderFlagsV1,
        secret_adapters.TruffleHogFlagsV1,
        collection_adapters.NativeCollectionFlagsV1, collection_adapters.KatanaFlagsV1,
    )}


def _pins(manifest: ToolComparisonManifestV1) -> set[str]:
    run = manifest.candidate.run
    refs = {run.input_manifest_sha256, run.work_contract_sha256, run.environment_sha256,
            manifest.oracle_manifest_sha256, manifest.sample_protocol_sha256}
    refs.update(item for item in (manifest.allowed_trace_sha256,
                                 manifest.independence_review_sha256) if item is not None)
    for side in (manifest.candidate, manifest.comparator):
        refs.update((side.artifact_sha256, side.dependency_manifest_sha256,
                     side.flags_manifest_sha256))
        for adapter in (side.input_adapter, side.output_adapter):
            refs.update((adapter.implementation_sha256, adapter.synthetic_fixture_manifest_sha256,
                         adapter.validation_receipt_sha256))
    return refs


def _adapter(side: ComparisonToolV1, lane: Lane, artifacts: _Artifacts) -> _Adapter | None:
    adapter = side.output_adapter
    if lane == "B-COLLECT":
        collection_contracts: dict[str, tuple[
            str, str, type[collection_adapters.NativeCollectionFlagsV1 | collection_adapters.KatanaFlagsV1],
            _FlaggedAdapter[collection_adapters.AdaptedCollection],
        ]] = {
            "bundleinspector": (side.revision, collection_adapters.NATIVE_COLLECTION_ADAPTER,
                                collection_adapters.NativeCollectionFlagsV1, collection_adapters.adapt_native_collection),
            "katana": (collection_adapters.KATANA_REVISION, collection_adapters.KATANA_ADAPTER,
                       collection_adapters.KatanaFlagsV1, collection_adapters.adapt_katana_collection),
        }
        collection_contract = collection_contracts.get(side.tool)
        if (collection_contract is not None and side.revision == collection_contract[0]
                and adapter.revision == collection_contract[1]
                and adapter.implementation_sha256 == collection_adapters.adapter_implementation_sha256()):
            collection_flags = artifacts.model(side.flags_manifest_sha256, collection_contract[2])
            if collection_flags.mode != side.mode:
                raise ValueError("collection_flags_mode_mismatch")
            return partial(collection_contract[3], flags=collection_flags)
        return None
    if lane == "B-SECRET":
        secret_contracts: dict[str, tuple[
            str, str, type[_ClosedModel], _FlaggedAdapter[secret_adapters.AdaptedSecrets],
        ]] = {
            "bundleinspector": (side.revision, secret_adapters.NATIVE_SECRET_ADAPTER,
                                secret_adapters.NativeSecretFlagsV1, secret_adapters.adapt_native_secrets),
            "secretfinder": (secret_adapters.SECRETFINDER_REVISION, secret_adapters.SECRETFINDER_ADAPTER,
                             secret_adapters.SecretFinderFlagsV1, secret_adapters.adapt_secretfinder),
            "trufflehog": (secret_adapters.TRUFFLEHOG_REVISION, secret_adapters.TRUFFLEHOG_ADAPTER,
                           secret_adapters.TruffleHogFlagsV1, secret_adapters.adapt_trufflehog),
        }
        secret_contract = secret_contracts.get(side.tool)
        if (secret_contract is not None and side.revision == secret_contract[0]
                and adapter.revision == secret_contract[1]
                and adapter.implementation_sha256 == secret_adapters.adapter_implementation_sha256()):
            secret_flags = artifacts.model(side.flags_manifest_sha256, secret_contract[2])
            if side.tool == "secretfinder":
                def adapt_secretfinder(data: bytes, sources: dict[str, str]) -> secret_adapters.AdaptedSecrets:
                    source_bytes = {name: artifacts.read(digest) for name, digest in sources.items()}
                    return secret_adapters.adapt_secretfinder(data, sources, flags=secret_flags, source_bytes=source_bytes)

                return adapt_secretfinder
            return partial(secret_contract[3], flags=secret_flags)
        return None
    if lane != "B-URL":
        return None
    if (side.tool == "linkfinder" and side.revision == LINKFINDER_REVISION
            and adapter.revision == LINKFINDER_ADAPTER
            and adapter.implementation_sha256 == linkfinder_adapter_implementation_sha256()):
        flags = artifacts.model(side.flags_manifest_sha256, LinkFinderFlagsV1)

        def adapt(data: bytes, sources: dict[str, str]) -> AdaptedEndpoints:
            if len(sources) != 1:
                raise ValueError("linkfinder_requires_single_source")
            source = artifacts.read(next(iter(sources.values())))
            return adapt_linkfinder_urls(data, sources, flags=flags, source_bytes=source)

        return adapt
    if adapter.implementation_sha256 != adapter_implementation_sha256():
        return None
    if side.tool == "bundleinspector" and adapter.revision == NATIVE_ADAPTER:
        return adapt_native_endpoints
    if (side.tool == "jsluice" and side.revision == JSLUICE_REVISION
            and adapter.revision == JSLUICE_ADAPTER):
        return adapt_jsluice_urls
    return None


def _fixture_replay(
    artifacts: _Artifacts, side: ComparisonToolV1, adapter: _Adapter,
    inputs: dict[str, dict[str, str]], input_digest: str,
) -> None:
    declaration = side.output_adapter
    fixtures = artifacts.model(declaration.synthetic_fixture_manifest_sha256, AdapterFixturesV1)
    receipt = artifacts.model(declaration.validation_receipt_sha256, AdapterReceiptV1)
    if (
        fixtures.adapter_revision != declaration.revision or fixtures.tool_revision != side.revision
        or fixtures.input_manifest_sha256 == input_digest
        or receipt.adapter_revision != declaration.revision
        or receipt.implementation_sha256 != declaration.implementation_sha256
        or receipt.fixture_manifest_sha256 != declaration.synthetic_fixture_manifest_sha256
    ):
        raise ValueError("adapter_fixture_identity_mismatch")
    _, fixture_inputs = _load_inputs(artifacts, fixtures.input_manifest_sha256)
    evaluated_hashes = {digest for source_map in inputs.values() for digest in source_map.values()}
    if any(digest in evaluated_hashes for source_map in fixture_inputs.values()
           for digest in source_map.values()):
        raise ValueError("adapter_fixtures_overlap_comparison_inputs")
    digests = []
    for case in fixtures.cases:
        if case.sample_id not in fixture_inputs:
            raise ValueError("fixture_sample_not_in_input_manifest")
        adapted = adapter(artifacts.read(case.output_sha256, limit=MAX_OUTPUT_BYTES),
                          fixture_inputs[case.sample_id])
        actual = evidence_digest([item.model_dump(mode="json") for item in adapted.records])
        if actual != case.expected_records_sha256:
            raise ValueError("adapter_fixture_result_mismatch")
        digests.append(actual)
    if receipt.replay_result_sha256 != evidence_digest(digests):
        raise ValueError("adapter_replay_receipt_mismatch")


def _load_inputs(
    artifacts: _Artifacts, digest: str,
) -> tuple[dict[str, InputSampleV1], dict[str, dict[str, str]]]:
    manifest = artifacts.model(digest, InputManifestV1)
    samples = {item.sample_id: item for item in manifest.samples}
    if len(samples) != len(manifest.samples):
        raise ValueError("duplicate_input_sample")
    inputs = {name: {item.filename: item.sha256 for item in sample.files}
              for name, sample in samples.items()}
    for sample in samples.values():
        for item in sample.files:
            artifacts.read(item.sha256, retain=False)
    return samples, inputs


def _input_adapter_replay(
    artifacts: _Artifacts, side: ComparisonToolV1, manifest: ToolComparisonManifestV1,
    adapter: _Adapter | None, inputs: dict[str, dict[str, str]], input_digest: str,
    scratch_root: Path | None,
) -> dict:
    """Replay our declared identity transport; vendor execution stays unattested."""
    declaration = side.input_adapter
    unsupported = {"status": "UNSUPPORTED", "scope": "local_file_staging"}
    if (
        manifest.lane not in {"B-URL", "B-SECRET"} or manifest.input_kind != "local-bytes"
        or adapter is None or declaration.revision != input_adapters.LOCAL_FILES_IDENTITY_ADAPTER
        or declaration.implementation_sha256 != input_adapters.input_adapter_implementation_sha256()
    ):
        return unsupported
    fixtures = artifacts.model(declaration.synthetic_fixture_manifest_sha256,
                               input_adapters.InputAdapterFixturesV1)
    receipt = artifacts.model(declaration.validation_receipt_sha256, AdapterReceiptV1)
    if (
        fixtures.adapter_revision != declaration.revision or fixtures.tool_revision != side.revision
        or fixtures.input_manifest_sha256 == input_digest
        or receipt.adapter_revision != declaration.revision
        or receipt.implementation_sha256 != declaration.implementation_sha256
        or receipt.fixture_manifest_sha256 != declaration.synthetic_fixture_manifest_sha256
    ):
        raise ValueError("input_adapter_fixture_identity_mismatch")
    _, fixture_inputs = _load_inputs(artifacts, fixtures.input_manifest_sha256)
    cases = {case.sample_id: case for case in fixtures.cases}
    if len(cases) != len(fixtures.cases) or set(cases) != set(fixture_inputs):
        raise ValueError("input_adapter_fixture_population_mismatch")
    evaluated_hashes = {digest for sources in inputs.values() for digest in sources.values()}
    if any(digest in evaluated_hashes for sources in fixture_inputs.values() for digest in sources.values()):
        raise ValueError("input_adapter_fixtures_overlap_comparison_inputs")
    populations = (*fixture_inputs.values(), *inputs.values())
    if (
        sum(len(sources) for sources in populations) > 4096
        or sum(artifacts.verified[digest] for sources in populations for digest in sources.values())
        > input_adapters.MAX_INPUT_TOTAL_BYTES
    ):
        raise ValueError("input_adapter_replay_budget_exceeded")
    if side.tool in {"linkfinder", "secretfinder"} and any(len(sources) != 1 for sources in populations):
        raise ValueError("input_adapter_requires_single_local_file")

    def replay(sources: dict[str, str]) -> str:
        records = input_adapters.replay_local_files(sources, artifacts.read, scratch_root=scratch_root)
        return evidence_digest([record.model_dump(mode="json") for record in records])

    fixture_digests = []
    for case in fixtures.cases:
        actual = replay(fixture_inputs[case.sample_id])
        if actual != case.expected_files_sha256:
            raise ValueError("input_adapter_fixture_result_mismatch")
        fixture_digests.append(actual)
    fixture_replay = evidence_digest(fixture_digests)
    if receipt.replay_result_sha256 != fixture_replay:
        raise ValueError("input_adapter_replay_receipt_mismatch")
    evaluated = {sample_id: replay(sources) for sample_id, sources in sorted(inputs.items())}
    return {
        "status": "REPLAY_VERIFIED", "scope": "local_file_staging",
        "fixture_case_count": len(cases), "fixture_replay_sha256": fixture_replay,
        "sample_count": len(inputs), "file_count": sum(len(sources) for sources in inputs.values()),
        "byte_count": sum(artifacts.verified[digest] for sources in inputs.values() for digest in sources.values()),
        "evaluated_inputs_sha256": evidence_digest(evaluated),
    }


def _quality(adapted: _Adapted, labels: Sequence[_OracleLabel], lane: Lane = "B-URL") -> dict:
    if lane in {"B-SECRET", "B-COLLECT"}:
        if lane == "B-SECRET" and isinstance(adapted, secret_adapters.AdaptedSecrets):
            result = assess_secret_metrics(adapted, labels)
        elif lane == "B-COLLECT" and isinstance(adapted, collection_adapters.AdaptedCollection):
            result = assess_collection_metrics(adapted, labels)
        else:
            raise ValueError("adapted_output_lane_mismatch")
        lane_records = cast(
            secret_adapters.AdaptedSecrets | collection_adapters.AdaptedCollection, adapted,
        ).records
        result["candidate_set_sha256"] = evidence_digest(sorted({_canonical(item.key()).decode()
                                                                for item in lane_records}))
        result["contract_records_sha256"] = evidence_digest(sorted(_canonical(item.model_dump(mode="json")).decode()
                                                                   for item in adapted.records))
        result["contract_metrics"] = {}
        return result
    if not isinstance(adapted, AdaptedEndpoints):
        raise ValueError("adapted_output_lane_mismatch")
    # The closed oracle model is selected from the same lane before this call.
    endpoint_labels = cast(Sequence[OracleLabelV1], labels)
    keys = {item.endpoint_key() for item in adapted.records}
    positive = {item.key() for item in endpoint_labels if item.is_endpoint}
    negative = {item.key() for item in endpoint_labels if not item.is_endpoint}
    return {
        "raw_record_count": len(adapted.records), "unique_candidate_count": len(keys),
        "duplicate_record_count": len(adapted.records) - len(keys),
        "true_positives": len(keys & positive), "false_positives": len(keys & negative),
        "false_negatives": len(positive - keys),
        "unadjudicated_candidates": len(keys - positive - negative),
        "unsupported_semantics": list(adapted.unsupported_kinds),
        "ignored_nonendpoint_records": adapted.ignored_nonendpoint_records,
        "candidate_set_sha256": evidence_digest(sorted(keys)),
        "contract_records_sha256": evidence_digest(sorted(
            _canonical(item.model_dump(mode="json")).decode() for item in adapted.records
        )),
        "contract_metrics": _contract_metrics(adapted, endpoint_labels),
    }


def _contract_metrics(adapted: AdaptedEndpoints, labels: Sequence[OracleLabelV1]) -> dict:
    """Exact comparisons on explicitly adjudicated positive endpoint identities.

    Conflicting duplicate contracts never select a favorable prediction. Unknown
    fields and unlabelled opportunities remain unknown, including empty bodies
    that the native producer could not resolve. Endpoint FP/FN stay in _quality.
    """
    records: dict[tuple[str, str, str], list[EndpointRecordV1]] = {}
    for item in adapted.records:
        records.setdefault(item.endpoint_key(), []).append(item)
    positive = [item for item in labels if item.is_endpoint]

    def assess(
        metric: str, expected_value: Callable[[OracleLabelV1], Hashable | None],
        actual_value: Callable[[EndpointRecordV1, OracleLabelV1], Hashable | None],
    ) -> dict:
        counts = dict.fromkeys(("correct", "incorrect", "missing_prediction", "unknown_prediction",
                                "ambiguous_prediction", "unadjudicated_opportunities"), 0)
        for label in positive:
            expected = expected_value(label)
            if expected is None:
                counts["unadjudicated_opportunities"] += 1
                continue
            candidates = records.get(label.key(), ())
            if not candidates:
                counts["missing_prediction"] += 1
                continue
            values = [actual_value(item, label) for item in candidates]
            if any(value is None for value in values):
                counts["unknown_prediction"] += 1
            elif len(set(values)) != 1:
                counts["ambiguous_prediction"] += 1
            else:
                counts["correct" if values[0] == expected else "incorrect"] += 1
        eligible = len(positive) - counts["unadjudicated_opportunities"]
        status = ("UNSUPPORTED" if metric not in adapted.metric_capabilities or not eligible else
                  "INCOMPLETE" if any(counts[key] for key in (
                      "unknown_prediction", "ambiguous_prediction", "unadjudicated_opportunities",
                  )) else "ASSESSED")
        return {"population": "adjudicated-positive-endpoints", "status": status,
                "opportunities": eligible, **counts,
                "accuracy": counts["correct"] / eligible if status == "ASSESSED" else None}

    def location(
        value: OracleLabelV1 | EndpointRecordV1, expected: OracleLabelV1 | None = None,
    ) -> tuple[int, int | None] | None:
        if value.source_location is None:
            return None
        expected_location = expected.source_location if expected is not None else None
        if expected is not None and expected_location is None:
            return None
        if (expected_location is not None
                and value.source_location.coordinate_system() != expected_location.coordinate_system()):
            # No implicit normalization, base conversion, or byte/code-unit
            # equivalence can establish that two positions refer to one place.
            return None
        if expected_location is not None and expected_location.column is not None and value.source_location.column is None:
            return None
        return (value.source_location.line, value.source_location.column
                if expected_location is None or expected_location.column is not None else None)

    def parameters(
        value: OracleLabelV1 | EndpointRecordV1,
    ) -> tuple[frozenset[str], frozenset[str]] | None:
        if value.query_parameters is None or value.body_parameters is None:
            return None
        return frozenset(value.query_parameters), frozenset(value.body_parameters)

    return {
        "source_location_accuracy": assess("source_location_accuracy", location, location),
        "request_method_accuracy": assess(
            "request_method_accuracy", lambda item: item.method or None, lambda item, _: item.method or None,
        ),
        "request_parameter_accuracy": assess(
            "request_parameter_accuracy", parameters, lambda item, _: parameters(item),
        ),
    }


def _oracle_opportunities(
    lane: Lane, labels: Mapping[str, Sequence[_OracleLabel]], measured_samples: Collection[str],
    samples: dict[str, InputSampleV1],
) -> ComparisonOpportunities:
    measured = [item for name in measured_samples for item in labels[name]]
    positive_field = {"B-URL": "is_endpoint", "B-SECRET": "is_secret",
                      "B-COLLECT": "expected_discovery"}.get(lane)
    result: ComparisonOpportunities = {
        "positive_opportunities": len({item.key() for item in measured if getattr(item, positive_field)}),
        "negative_opportunities": len({item.key() for item in measured if not getattr(item, positive_field)}),
    } if positive_field is not None else {"positive_opportunities": 0, "negative_opportunities": 0}
    if lane == "B-SECRET":
        result["lane_metrics"] = {}
        secret_labels = cast(list[SecretOracleLabelV1], measured)
        for provider in sorted({item.provider for item in secret_labels}):
            population = [item for item in secret_labels if item.provider == provider]
            result["lane_metrics"][provider] = {
                "source_groups": len({samples[item.sample_id].group_id for item in population}),
                "positive_opportunities": len({item.key() for item in population if item.is_secret}),
                "negative_opportunities": len({item.key() for item in population if not item.is_secret}),
            }
    elif lane == "B-COLLECT":
        result["lane_metrics"] = {}
        for name, field in zip(COLLECTION_COVERAGE_METRICS,
                               ("expected_discovery", "is_asset", "is_late_script"), strict=True):
            collection_population = [item for item in measured if getattr(item, field)]
            result["lane_metrics"][name] = {
                "source_groups": len({samples[item.sample_id].group_id for item in collection_population}),
                "positive_opportunities": len({item.key() for item in collection_population}),
                "negative_opportunities": 0,
            }
    return result


def _zero_opportunity_metric(metric: str, item: dict | None) -> bool:
    if item is None or item["status"] != "UNSUPPORTED":
        return False
    if metric in {"provider_precision", "provider_recall"}:
        return bool(item["numerator"] == item["denominator"] == 0)
    if metric in COLLECTION_COVERAGE_METRICS:
        return (item.get("supported") is True and item["opportunities"] == 0
                and item.get("unadjudicated_opportunities", 0) == 0)
    if metric == "public_config_false_positives":
        return bool(item["opportunities"] == item["count"] == 0)
    return False


def _aggregate_lane_metrics(
    manifest: ToolComparisonManifestV1, rows: Sequence[ComparisonRow], unsupported: dict[str, list[str]],
) -> dict:
    if manifest.lane not in {"B-SECRET", "B-COLLECT"}:
        return {}
    metrics = set(comparison_preflight(manifest)["required_metrics"]) - {"wall_time", "process_tree_memory"}
    result: dict[str, dict[str, dict]] = {}
    for side in ("candidate", "comparator"):
        measured = [row for row in rows if row["side"] == side and row["phase"] == "measured"]
        unique: dict[str, dict | None] = {}
        for row in measured:
            unique.setdefault(row["sample_id"], row["quality"])
        stable = all(row["quality"] == unique[row["sample_id"]] for row in measured)
        result[side] = {}
        for metric in sorted(metrics):
            observations = [quality["metrics"].get(metric) if quality is not None else None
                            for quality in unique.values()]
            complete = bool(observations) and stable and all(
                item is not None and (item["status"] == "ASSESSED" or _zero_opportunity_metric(metric, item))
                for item in observations
            )
            counts, value = {}, None
            observed = [item for item in observations if item is not None]
            if metric in {"provider_precision", "provider_recall"}:
                counts = {field: sum(item[field] for item in observed) for field in ("numerator", "denominator")}
                complete &= counts["denominator"] > 0
                if complete:
                    value = counts["numerator"] / counts["denominator"]
            elif metric in COLLECTION_COVERAGE_METRICS:
                counts = {"covered": sum(item["observed_covered"] for item in observed),
                          "opportunities": sum(item["opportunities"] for item in observed)}
                complete &= counts["opportunities"] > 0
                if complete:
                    value = counts["covered"] / counts["opportunities"]
            elif metric == "public_config_false_positives":
                counts = {field: sum(item[field] for item in observed) for field in ("count", "opportunities")}
                complete &= counts["opportunities"] > 0
                if complete:
                    value = counts["count"]
            elif complete:
                value = sum(item["value"] for item in observed)
            status = "ASSESSED" if complete else "UNSUPPORTED_OR_INCOMPLETE"
            result[side][metric] = {"status": status, "sample_count": len(unique), **counts, "value": value}
            if complete and metric in getattr(manifest, side).reported_metrics and metric in unsupported[side]:
                unsupported[side].remove(metric)
    return result


def _has_quality_intervals(result: dict) -> bool:
    quality = result["quality"] or {}
    return (
        any(quality.get(name) is not None for name in ("precision_difference_95_ci", "recall_difference_95_ci"))
        or any(metric["candidate_minus_comparator_95_ci"] is not None
               for metric in result["collection_metrics"].values())
        or any(provider[metric]["candidate_minus_comparator_95_ci"] is not None
               for provider in result["provider_metrics"].values() for metric in ("precision", "recall"))
        or any(metric["candidate_minus_comparator_accuracy_95_ci"] is not None
               for metric in result["contract_metrics"].values())
    )


def validate_comparison_evidence(
    manifest: object, evidence: object, artifact_root: Path, *, scratch_root: Path | None = None,
    trust_policy: object = None, attestations: object = None,
) -> dict:
    """Verify local artifacts and keep every frozen attempt in a raw-free receipt."""
    manifest = ToolComparisonManifestV1.model_validate(manifest)
    evidence = ComparisonEvidenceV1.model_validate(evidence)
    if (trust_policy is None) != (attestations is None):
        raise ValueError("comparison_trust_policy_and_attestations_required_together")
    manifest_digest = hashlib.sha256(canonical_manifest_bytes(manifest)).hexdigest()
    if evidence.manifest_sha256 != manifest_digest:
        raise ValueError("evidence_manifest_identity_mismatch")
    artifacts = _Artifacts(artifact_root)
    for digest in sorted(_pins(manifest)):
        artifacts.read(digest, retain=False)
    input_digest = manifest.candidate.run.input_manifest_sha256
    samples, inputs = _load_inputs(artifacts, input_digest)
    protocol = artifacts.model(manifest.sample_protocol_sha256, SampleProtocolV1)
    if (protocol.lane != manifest.lane or protocol.cohort_id != manifest.cohort_id
            or protocol.input_manifest_sha256 != input_digest):
        raise ValueError("sample_protocol_identity_mismatch")
    pairs = {item.pair_id: item.sample_id for item in protocol.pairs}
    schedules = {item.pair_id: item for item in protocol.pairs}
    if len(pairs) != len(protocol.pairs) or set(pairs.values()) != set(samples):
        raise ValueError("sample_protocol_population_mismatch")
    actual = {(item.pair_id, item.side) for item in evidence.attempts}
    expected = {(pair, side) for pair in pairs for side in ("candidate", "comparator")}
    if actual != expected or len(actual) != len(evidence.attempts):
        raise ValueError("attempt_ledger_missing_duplicate_or_unplanned")
    oracle = None
    review = None
    labels: dict[str, list[_OracleLabel]] = {name: [] for name in samples}
    label_status = "UNSUPPORTED_LANE"
    oracle_models: dict[str, type[_Oracle]] = {
        "B-URL": URLOracleV1, "B-SECRET": SecretOracleV1, "B-COLLECT": CollectionOracleV1,
    }
    if manifest.lane in oracle_models:
        oracle = artifacts.model(manifest.oracle_manifest_sha256, oracle_models[manifest.lane])
        if (oracle.input_manifest_sha256 != input_digest
                or oracle.label_population != manifest.label_population):
            raise ValueError("oracle_identity_mismatch")
        seen = set()
        for item in oracle.labels:
            key = (item.sample_id, item.key())
            sources = inputs.get(item.sample_id, {})
            bound = (item.key() in {(digest, hashlib.sha256(url.encode("utf-8")).hexdigest())
                                    for url, digest in sources.items()} if isinstance(item, CollectionOracleLabelV1)
                     else item.source_sha256 in sources.values())
            if not bound or key in seen:
                raise ValueError("oracle_source_or_label_mismatch")
            if (isinstance(item, CollectionOracleLabelV1) and item.expected_body_bytes is not None
                    and item.expected_body_bytes != artifacts.verified[item.resource_sha256]):
                raise ValueError("oracle_resource_size_mismatch")
            seen.add(key)
            labels[item.sample_id].append(item)
        label_status = "DEVELOPMENT_LABELS" if oracle.label_population == "development_visible" else "UNASSESSED"
        if manifest.independence_review_sha256 is not None:
            review = artifacts.model(manifest.independence_review_sha256, IndependenceReviewV1)
            if (review.oracle_manifest_sha256 != manifest.oracle_manifest_sha256
                    or review.input_manifest_sha256 != input_digest
                    or review.disposition != oracle.label_population):
                raise ValueError("label_review_identity_mismatch")
            if review.disposition == "independent_declared":
                contributors = set(review.tool_contributor_ids) | set(review.adapter_contributor_ids)
                if set(review.reviewer_ids) & (set(oracle.author_ids) | contributors):
                    raise ValueError("label_reviewer_roles_overlap")
                if set(oracle.author_ids) & contributors:
                    raise ValueError("label_author_is_tool_or_adapter_contributor")
                label_status = "INDEPENDENCE_DECLARATION_CHECKED_NOT_ATTESTED"
    attestation_status = {"status": "NOT_SUPPLIED"}
    if attestations is not None:
        if label_status != "INDEPENDENCE_DECLARATION_CHECKED_NOT_ATTESTED" or oracle is None or review is None:
            raise ValueError("attestation_requires_independent_label_review")
        attestation_status = verify_comparison_attestations(
            trust_policy, attestations, manifest_sha256=manifest_digest,
            evidence_sha256=evidence_digest(evidence),
            independence_review_sha256=manifest.independence_review_sha256,
            reviewer_ids=review.reviewer_ids, author_ids=oracle.author_ids,
            contributor_ids=(*review.tool_contributor_ids, *review.adapter_contributor_ids),
        )
        label_status = "TRUSTED_INDEPENDENT_REVIEW_ATTESTED"
    adapters = {}
    input_replays = {}
    for name in ("candidate", "comparator"):
        side = getattr(manifest, name)
        output_adapter = _adapter(side, manifest.lane, artifacts)
        adapters[name] = output_adapter
        if output_adapter is not None:
            if side.tool == "jsluice":
                artifacts.model(side.flags_manifest_sha256, JSLuiceFlagsV1)
            _fixture_replay(artifacts, side, output_adapter, inputs, input_digest)
        input_replays[name] = _input_adapter_replay(
            artifacts, side, manifest, adapters[name], inputs, input_digest, scratch_root,
        )
    rows: list[ComparisonRow] = []
    unsupported = {}
    supported = {"endpoint_precision", "endpoint_recall"} if manifest.lane == "B-URL" else set()
    for name, adapter in adapters.items():
        available = supported & set(getattr(manifest, name).reported_metrics) if adapter else set()
        unsupported[name] = sorted(set(comparison_preflight(manifest)["required_metrics"]) - available)
    blockers = {"EXECUTION_PROVENANCE_NOT_ATTESTED", "LABEL_INDEPENDENCE_NOT_ATTESTED"}
    if attestations is not None:
        blockers.clear()
    if any(replay["status"] != "REPLAY_VERIFIED" for replay in input_replays.values()):
        blockers.add("INPUT_ADAPTER_BEHAVIOR_NOT_ATTESTED")
    if manifest.evidence_kind == "synthetic":
        blockers.add("SYNTHETIC_EVIDENCE_ONLY")
    for attempt in evidence.attempts:
        side = getattr(manifest, attempt.side)
        if attempt.tool_contract_sha256 != evidence_digest(side):
            raise ValueError("attempt_tool_contract_mismatch")
        observation: ComparisonObservation | None = None
        if attempt.observation_sha256 is not None:
            observed = artifacts.model(attempt.observation_sha256, AttemptObservationV1)
            if any(getattr(observed, name) != getattr(attempt, name)
                   for name in ("pair_id", "side", "tool_contract_sha256", "status")):
                raise ValueError("attempt_observation_identity_mismatch")
            artifacts.read(observed.observer_artifact_sha256, retain=False)
            observation = {
                "wall_time_ms": observed.wall_time_ms,
                "wall_time_censored": observed.wall_time_censored,
                "process_tree_memory_peak_bytes": observed.process_tree_memory_peak_bytes,
                "process_tree_sampling_complete": observed.process_tree_sampling_complete,
                "status": ("TRUSTED_OBSERVER_ATTESTED" if attestations is not None
                           else "SUPPLIED_OBSERVATION_NOT_CALIBRATED"),
            }
        else:
            blockers.add("OBSERVATIONS_MISSING")
        output = (artifacts.read(attempt.output_sha256, limit=MAX_OUTPUT_BYTES)
                  if attempt.output_sha256 is not None else None)
        quality = None
        adapter = adapters[attempt.side]
        if attempt.status == "completed" and adapter is not None:
            if output is None:
                raise ValueError("completed_attempt_output_missing")
            quality = _quality(adapter(output, inputs[pairs[attempt.pair_id]]),
                               labels[pairs[attempt.pair_id]], manifest.lane)
            if quality["unadjudicated_candidates"]:
                blockers.add("OUTPUT_CANDIDATES_UNADJUDICATED")
            if quality["unsupported_semantics"]:
                blockers.add("OUTPUT_SEMANTICS_UNSUPPORTED")
            if "network_trace_unobserved" in quality.get("unsupported_measurements", ()):
                blockers.add("COLLECTION_NETWORK_TRACE_UNOBSERVED")
            if not labels[pairs[attempt.pair_id]]:
                blockers.add("ORACLE_LABELS_MISSING")
        if attempt.status != "completed":
            blockers.add("NONCOMPLETED_ATTEMPTS_RETAINED")
        rows.append({
            "pair_id": attempt.pair_id, "sample_id": pairs[attempt.pair_id],
            "phase": schedules[attempt.pair_id].phase,
            "execution_order": schedules[attempt.pair_id].execution_order,
            "group_id": samples[pairs[attempt.pair_id]].group_id, "side": attempt.side,
            "status": attempt.status, "reason_code": attempt.reason_code,
            "adapter_status": "SUPPORTED" if adapter else "UNSUPPORTED",
            "quality": quality, "observation": observation,
            "output_sha256": attempt.output_sha256,
        })
    measured_samples = {pair.sample_id for pair in protocol.pairs if pair.phase == "measured"}
    opportunities = _oracle_opportunities(manifest.lane, labels, measured_samples, samples)
    source_groups: dict[str, str] = {}
    source_samples: dict[str, str] = {}
    shared_source_groups = False
    repeated_source_samples = False
    for sample_id in measured_samples:
        for source_hash in inputs[sample_id].values():
            group = samples[sample_id].group_id
            previous = source_groups.setdefault(source_hash, group)
            shared_source_groups |= previous != group
            previous_sample = source_samples.setdefault(source_hash, sample_id)
            repeated_source_samples |= previous_sample != sample_id
    statistics_result = assess_comparison_statistics(
        protocol, rows, opportunities=opportunities, shared_source_groups=shared_source_groups,
        budget=manifest.candidate.run.budget,
        repeated_source_samples=repeated_source_samples,
    )
    blockers.update(statistics_result["blockers"])
    contract_metrics: dict[str, dict[str, dict]] = {}
    for side in ("candidate", "comparator"):
        # These are artifact-scoped measurements, still subject to provenance
        # and sampling blockers. A missing/censored series never becomes zeros.
        available = set(getattr(manifest, side).reported_metrics)
        if statistics_result["wall_time"] is not None and "wall_time" in available:
            unsupported[side].remove("wall_time")
        if statistics_result["process_tree_memory"] is not None and "process_tree_memory" in available:
            unsupported[side].remove("process_tree_memory")
        measured_rows = [row for row in rows if row["side"] == side and row["phase"] == "measured"]
        contract_metrics[side] = {}
        for metric in (("source_location_accuracy", "request_method_accuracy", "request_parameter_accuracy")
                       if manifest.lane == "B-URL" else ()):
            metric_rows = [row["quality"]["contract_metrics"][metric] if row["quality"] is not None else None
                           for row in measured_rows]
            samples_seen: dict[str, dict | None] = {}
            for row, metric_item in zip(measured_rows, metric_rows, strict=True):
                samples_seen.setdefault(row["sample_id"], metric_item)
            assessed = bool(metric_rows) and all(item is not None and item["status"] == "ASSESSED" for item in metric_rows)
            stable = all(item == samples_seen[row["sample_id"]]
                         for row, item in zip(measured_rows, metric_rows, strict=True))
            counts = {field: sum(item[field] for item in samples_seen.values() if item is not None)
                      for field in ("opportunities", "correct", "incorrect", "missing_prediction", "unknown_prediction",
                                    "ambiguous_prediction", "unadjudicated_opportunities")}
            metric_status = "ASSESSED" if assessed and stable else "UNSUPPORTED_OR_INCOMPLETE"
            contract_metrics[side][metric] = {
                "status": metric_status, "sample_count": len(samples_seen), **counts,
                "accuracy": counts["correct"] / counts["opportunities"] if metric_status == "ASSESSED" else None,
            }
            if metric_status == "ASSESSED" and metric in available:
                unsupported[side].remove(metric)
    lane_metrics = _aggregate_lane_metrics(manifest, rows, unsupported)
    if any(unsupported.values()):
        blockers.add("REQUIRED_METRICS_UNSUPPORTED")
    preflight = comparison_preflight(manifest)
    claim_status = ("UNSUPPORTED" if any(unsupported.values()) else "INCONCLUSIVE"
                    if blockers else statistics_result["status"])
    claim = (f"Trusted-witness comparison result: {claim_status} for {preflight['claim_scope']}."
             if not blockers else preflight["claim"])
    return {
        "schema_revision": "tool-comparison-evidence-receipt-v1",
        "comparison_id": manifest.comparison_id, "manifest_sha256": manifest_digest,
        "evidence_sha256": evidence_digest(evidence), "artifact_status": "HASH_VERIFIED",
        "verified_artifact_count": len(artifacts.verified), "verified_artifact_bytes": artifacts.total,
        "attempt_ledger_status": "COMPLETE_FOR_FROZEN_PROTOCOL",
        "attempt_status_counts": dict(sorted(Counter(item.status for item in evidence.attempts).items())),
        "attempts": rows, "label_status": label_status, "input_adapters": input_replays,
        "statistics": statistics_result,
        "contract_metrics": contract_metrics,
        "lane_metrics": lane_metrics,
        "attestation": attestation_status,
        "unsupported_metrics": unsupported, "blockers": sorted(blockers),
        "quality_status": ("ARTIFACT_SCOPED_GROUP_STATISTICS" if _has_quality_intervals(statistics_result)
                           else "ARTIFACT_SCOPED_DESCRIPTIVE_COUNTS"
                           if any(row["quality"] is not None for row in rows) else "NOT_ASSESSED"),
        "measurement_status": ("ARTIFACT_SCOPED_PAIRED_STATISTICS" if statistics_result["wall_time"] is not None
                               else "SUPPLIED_OBSERVATIONS_ONLY"
                               if any(row["observation"] is not None for row in rows) else "NOT_ASSESSED"),
        "claim_status": claim_status,
        "claim_scope": preflight["claim_scope"], "claim": claim,
        "execution_authorized": False, "release_approved": False,
    }
