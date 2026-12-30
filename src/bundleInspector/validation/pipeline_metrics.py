"""Bounded end-to-end certification for the public labeled detection corpus.

This gate deliberately joins the existing corpus oracle to the two real scanner entry points:
``_run_local_analysis`` for local files and ``BundleInspector.scan`` for remote HTTP targets.
The remote fixture is a real loopback HTTP server, scanned through the unmodified production
network path.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from bundleInspector.cli import _run_local_analysis
from bundleInspector.collector.manifest import ManifestCollector
from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.correlation_quality import correlation_quality_marker
from bundleInspector.core.orchestrator import BundleInspector
from bundleInspector.core.report_finalizer import is_canonical_report
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.tree_sitter_backend import LanguageHint
from bundleInspector.reporter.redaction import (
    snapshot_report_for_storage,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Category, Finding, LoadMethod, Report
from bundleInspector.storage.source_redaction_authority import (
    prepare_sanitized_source_redaction_authority,
    source_redaction_authority_structure,
)
from bundleInspector.validation.metrics import (
    RELEASE_GATE_KEYS,
    CorpusCase,
    CorpusError,
    Prediction,
    _contract_view,
    _corpus_fingerprint,
    _matches,
    _maximum_matching,
    load_manifest,
    run_corpus,
)

PIPELINE_PROFILE = "bundleinspector-operational-pipeline-v1"
PIPELINE_RESULT_SCHEMA_VERSION = 1
PIPELINE_CANONICALIZER_VERSION = 5

EXPECTED_CORPUS_FINGERPRINT = "df9f9cc1e699720f5fe8ca369ad468be96c44daaaea88916d901dc317bf82691"
EXPECTED_CASE_COUNT = 53
EXPECTED_LABEL_COUNT = 2_920
EXPECTED_ALL_FINDING_COUNT = 3_357
EXPECTED_UNADJUDICATED_COUNT = 437
EXPECTED_SHARD_BYTES = (125621, 125687, 125650, 125623)
EXPECTED_SHARD_FINDINGS = (842, 1_224, 370, 921)
EXPECTED_SHARD_ADJUDICATED = (788, 1_199, 37, 896)
EXPECTED_SHARD_UNADJUDICATED = (54, 25, 333, 25)
# Correlation caps as the completeness projection reports them. Every shard also caps the
# same-file clique pass, which is implied by file grouping and therefore not projected
# (CMP-02: `report_finalizer.correlation_graph_completeness_issue`, and the correlation-quality
# marker follows it): the local lane reports no cap issue, the remote lane only its runtime pass
# cap, whose truncation is an unknown lower bound.
EXPECTED_REMOTE_RUNTIME_CAP_PASSES = (1, 1, 1, 1)
EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN = (2, 4, 4, 2)
EXPECTED_REMOTE_REQUEST_COUNT = 326
EXPECTED_SUPPORT_MODULE_REQUEST_COUNT = 100
EXPECTED_STATIC_DISCOVERY_COUNT = 98
EXPECTED_MANIFEST_DISCOVERY_COUNT = 16
EXPECTED_MANIFEST_ONLY_DISCOVERY_COUNT = 8
EXPECTED_DIRECT_SEMANTIC_SHA256 = "9db0bf26e25626c4b81330c70fe5049e76456bb6a1b3f870c952aac3a21b89e2"
EXPECTED_GATE_PROFILE_FINGERPRINT = (
    "c32da097504024fffd96212d9a5032ca0a3e58bd4e4cba3e575566482c42e80a"
)
# Exact diagnostic events for the reviewed source effects; unlisted losses still fail.
EXPECTED_CASE_ANALYSIS_INCOMPLETE: Mapping[
    str, tuple[Mapping[str, object], ...],
] = {'endpoint-category-negative': ({'component': 'public_config_detector',
                                 'rule_id': 'public-config-detector',
                                 'phase': 'static_atob_authority',
                                 'reason': 'static_atob_effect_authority_unresolved',
                                 'partial_results': True,
                                 'limit': 256},
                                {'component': 'endpoint_detector',
                                 'rule_id': 'endpoint-detector',
                                 'phase': 'http_provenance',
                                 'reason': 'implicit_coercion_unresolved',
                                 'partial_results': True,
                                 'limit': 0, 'coverage_preserved': True},
                                {'component': 'endpoint_detector',
                                 'rule_id': 'endpoint-detector',
                                 'phase': 'http_provenance',
                                 'reason': 'ambient_property_read_unresolved',
                                 'partial_results': True,
                                 'limit': 0, 'coverage_preserved': True}),
 'route-category-negative': ({'component': 'endpoint_detector',
                              'rule_id': 'endpoint-detector',
                              'phase': 'http_provenance',
                              'reason': 'member_update_semantics_unresolved',
                              'partial_results': True,
                              'limit': 0, 'coverage_preserved': True},
                             {'component': 'route_detector',
                              'reason': 'route_catalog_dynamic_mutation',
                              'partial_results': True,
                              'declaration_name': 'AppNavigation',
                              'mutation_kind': 'computed_member_assignment',
                              'line': 502}),
 'flow-category-negative': ({'component': 'endpoint_detector',
                             'rule_id': 'endpoint-detector',
                             'phase': 'http_provenance',
                             'reason': 'member_update_semantics_unresolved',
                             'partial_results': True,
                             'limit': 0, 'coverage_preserved': True},),
 'dom-sink-category-negative': ({'component': 'endpoint_detector',
                                 'rule_id': 'endpoint-detector',
                                 'phase': 'http_provenance',
                                 'reason': 'member_update_semantics_unresolved',
                                 'partial_results': True,
                                 'limit': 0, 'coverage_preserved': True},),
 'flag-sdk-positive': ({'component': 'endpoint_detector',
                        'rule_id': 'endpoint-detector',
                        'phase': 'http_provenance',
                        'reason': 'ambient_property_read_unresolved',
                        'partial_results': True,
                        'limit': 0, 'coverage_preserved': True},),
 'flag-prose-negative': ({'component': 'endpoint_detector',
                          'rule_id': 'endpoint-detector',
                          'phase': 'http_provenance',
                          'reason': 'ambient_property_read_unresolved',
                          'partial_results': True,
                          'limit': 0, 'coverage_preserved': True},),
 'flag-generic-method-negative': ({'component': 'endpoint_detector',
                                   'rule_id': 'endpoint-detector',
                                   'phase': 'http_provenance',
                                   'reason': 'ambient_property_read_unresolved',
                                   'partial_results': True,
                                   'limit': 0, 'coverage_preserved': True},),
 'upload-formdata-positive': ({'component': 'endpoint_detector',
                               'rule_id': 'endpoint-detector',
                               'phase': 'http_provenance',
                               'reason': 'ambient_property_read_unresolved',
                               'partial_results': True,
                               'limit': 0, 'coverage_preserved': True},),
 'route-browser-router-positive': ({'component': 'endpoint_detector',
                                    'rule_id': 'endpoint-detector',
                                    'phase': 'http_provenance',
                                    'reason': 'exposed_array_state_unresolved',
                                    'partial_results': True,
                                    'limit': 0, 'coverage_preserved': True},
                                   {'component': 'endpoint_detector',
                                    'rule_id': 'endpoint-detector',
                                    'phase': 'http_provenance',
                                    'reason': 'ambient_property_write_unresolved',
                                    'partial_results': True,
                                    'limit': 0, 'coverage_preserved': True},
                                   {'component': 'endpoint_detector',
                                    'rule_id': 'endpoint-detector',
                                    'phase': 'http_provenance',
                                    'reason': 'ambient_property_read_unresolved',
                                    'partial_results': True,
                                    'limit': 0, 'coverage_preserved': True},
                                   {'component': 'endpoint_detector',
                                    'rule_id': 'endpoint-detector',
                                    'phase': 'http_provenance',
                                    'reason': 'implicit_coercion_unresolved',
                                    'partial_results': True,
                                    'limit': 0, 'coverage_preserved': True},
                                   {'component': 'endpoint_detector',
                                    'rule_id': 'endpoint-detector',
                                    'phase': 'http_provenance',
                                    'reason': 'member_update_semantics_unresolved',
                                    'partial_results': True,
                                    'limit': 0, 'coverage_preserved': True}),
 'modern-tsx-multidetector-positive': ({'component': 'endpoint_detector',
                                        'rule_id': 'endpoint-detector',
                                        'phase': 'http_provenance',
                                        'reason': 'member_update_semantics_unresolved',
                                        'partial_results': True,
                                        'limit': 0, 'coverage_preserved': True},),
 'minified-multidetector-positive': ({'component': 'endpoint_detector',
                                      'rule_id': 'endpoint-detector',
                                      'phase': 'http_provenance',
                                      'reason': 'ambient_property_read_unresolved',
                                      'partial_results': True,
                                      'limit': 0, 'coverage_preserved': True},
                                     {'component': 'endpoint_detector',
                                      'rule_id': 'endpoint-detector',
                                      'phase': 'http_provenance',
                                      'reason': 'member_update_semantics_unresolved',
                                      'partial_results': True,
                                      'limit': 0, 'coverage_preserved': True}),
 'dom-sink-safe-attribute-negative': ({'component': 'endpoint_detector',
                                       'rule_id': 'endpoint-detector',
                                       'phase': 'http_provenance',
                                       'reason': 'ambient_property_read_unresolved',
                                       'partial_results': True,
                                       'limit': 0, 'coverage_preserved': True},),
 'typed-web-flow-positive': ({'component': 'endpoint_detector',
                              'rule_id': 'endpoint-detector',
                              'phase': 'http_provenance',
                              'reason': 'ambient_property_read_unresolved',
                              'partial_results': True,
                              'limit': 0, 'coverage_preserved': True},
                             {'component': 'endpoint_detector',
                              'rule_id': 'endpoint-detector',
                              'phase': 'http_provenance',
                              'reason': 'member_update_semantics_unresolved',
                              'partial_results': True,
                              'limit': 0, 'coverage_preserved': True}),
 'typed-web-flow-shadow-negative': ({'component': 'endpoint_detector',
                                     'rule_id': 'endpoint-detector',
                                     'phase': 'http_provenance',
                                     'reason': 'escaped_callback_graph_unresolved',
                                     'partial_results': True,
                                     'limit': 0, 'coverage_preserved': True},
                                    {'component': 'endpoint_detector',
                                     'rule_id': 'endpoint-detector',
                                     'phase': 'http_provenance',
                                     'reason': 'member_update_semantics_unresolved',
                                     'partial_results': True,
                                     'limit': 0, 'coverage_preserved': True},
                                    {'component': 'location_urls',
                                     'phase': 'member_paths',
                                     'reason': 'member_path_budget_exhausted',
                                     'partial_results': True,
                                     'limit': 8, 'coverage_preserved': True})}
# Events a case's file adds only when a document page runs it as a script, as the remote lane
# does: the page gives the file a member-path summary for cross-script linking (modify_plan F03
# §9.1 item 4), which keeps at most 8 writes per global path and notes the budget for a path the
# file writes more often (§9.1 item 5). The direct and local lanes run no page and build no
# summary. Each of these files assigns `target.innerHTML` (an undeclared global) more than 8 times.
_PAGE_MEMBER_PATH_BUDGET_EVENT: Mapping[str, object] = {
    'component': 'location_urls',
    'phase': 'member_paths',
    'reason': 'member_path_budget_exhausted',
    'partial_results': True,
    'limit': 8, 'coverage_preserved': True,
}
EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE: Mapping[
    str, tuple[Mapping[str, object], ...],
] = {
    'dom-sink-category-negative': (_PAGE_MEMBER_PATH_BUDGET_EVENT,),
    'flow-category-negative': (_PAGE_MEMBER_PATH_BUDGET_EVENT,),
    'flow-confirmed-positive': (_PAGE_MEMBER_PATH_BUDGET_EVENT,),
    'flow-probable-positive': (_PAGE_MEMBER_PATH_BUDGET_EVENT,),
    'typed-web-flow-positive': (_PAGE_MEMBER_PATH_BUDGET_EVENT,),
}


SHARD_COUNT = 4
REPEAT_COUNT = 2
MAX_CASES = 64
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_MANIFEST_LINE_BYTES = 64 * 1024
MAX_GATES_BYTES = 64 * 1024
MAX_ASSET_SOURCE_BYTES = 128 * 1024
MAX_TOTAL_SOURCE_BYTES = 512 * 1024
MAX_SHARD_SOURCE_BYTES = 128 * 1024
MAX_FINDINGS_PER_SHARD = 4_096
MAX_TOTAL_FINDINGS = 4_096
MAX_REMOTE_REQUESTS_PER_SHARD = 64
MAX_FAILURES = 256
MAX_FAILURE_MESSAGE_CHARS = 192
MAX_FAILURE_OUTPUT_BYTES = 64 * 1024
MAX_ELAPSED_SECONDS: float | None = None
MAX_SIGNATURE_IJSON_DEPTH = 32
MAX_SIGNATURE_IJSON_NODES = 4_096
MAX_SIGNATURE_IJSON_BYTES = 65_536
MAX_IJSON_INTEGER = (1 << 53) - 1

_REMOTE_FIXTURE_ASSET_PREFIX = "/fixtures/assets"
_ANALYSIS_ISSUE_AGGREGATION = "code-stage-message-first-details-v1"
_ANALYSIS_ISSUE_COMPARISON = "unordered-exact-multiset-v1"

_LANE_DERIVED_METADATA_KEYS = frozenset(
    {
        "call_graph",
        "call_names",
        "default_object_exports",
        "download_surface",
        "dynamic_imports",
        "effective_noise",
        "effective_risk_score",
        "effective_risk_tier",
        "effective_severity",
        "enclosing_scope",
        "export_scopes",
        "exports",
        # Canonicalizer 5: names the finding that holds the keys above for its file, by a random id.
        "file_metadata_ref",
        "fp_reason",
        "fp_reason_code",
        "import_bindings",
        "imports",
        "initiator",
        "likely_fp",
        "load_context",
        "named_object_exports",
        "original_snippet",
        "original_snippet_lines",
        "raw_risk_score",
        "raw_risk_tier",
        "raw_severity",
        "re_export_bindings",
        "scope_parents",
        "scoped_calls",
        "source_occurrences",
        "source_occurrences_total",
        "source_occurrences_truncated",
        "test_context_reason",
        "third_party_file",
        "triage_reasons",
        "triage_state",
        "url_resolution",
        "virtual_source",
    }
)
# A request reconstruction's URL made absolute in the pages its asset ran in (F02 §13.2): only a
# lane that knows those pages (the remote scan) has it, and the remote fixture's ephemeral origin
# is part of every entry. Canonicalizer 4 compares the reconstruction without these fields.
_LANE_DERIVED_REQUEST_URL_FIELDS = frozenset({"absolute", "absolute_total"})

_LANGUAGE_HINTS: Mapping[str, LanguageHint] = {
    "javascript": "javascript",
    "typescript": "typescript",
    "jsx": "jsx",
    "tsx": "tsx",
    "minified": "javascript",
}
_LOOPBACK_HOST = "127.0.0.1"
_EXPECTED_CAP_MESSAGE = "Correlation analysis reached one or more deterministic graph caps"
_SUPPORT_STUB = b"export default null;\n"
_SUPPORT_STUB_HASH = hashlib.sha256(_SUPPORT_STUB).hexdigest()


class PipelineCorpusError(ValueError):
    """Raised when the operational gate cannot execute under its frozen profile."""


@dataclass(frozen=True)
class PipelineShard:
    """One deterministic, byte-balanced group of public corpus cases."""

    index: int
    cases: tuple[CorpusCase, ...]
    source_bytes: int

    @property
    def case_ids(self) -> tuple[str, ...]:
        return tuple(case.case_id for case in self.cases)


@dataclass
class PipelineValidationResult:
    """Bounded JSON result for CI, release review, and documentation evidence."""

    passed: bool
    corpus_fingerprint: str
    profile_fingerprint: str
    duration_seconds: float
    case_count: int
    label_count: int
    all_finding_count: int
    adjudicated_prediction_count: int
    unadjudicated_finding_count: int
    shard_bytes: tuple[int, ...]
    shard_findings: tuple[int, ...]
    direct_semantic_sha256: str
    local_semantic_sha256: tuple[str, ...]
    remote_semantic_sha256: tuple[str, ...]
    local_runs: int
    remote_runs: int
    remote_request_count: int
    support_module_request_count: int
    static_discovery_count: int
    manifest_discovery_count: int
    manifest_only_discovery_count: int
    persisted_report_count: int
    failures: list[str]
    failure_count: int

    def to_dict(self) -> dict[str, Any]:
        """Return a stable, finite JSON projection without raw findings or source."""
        return {
            "schema_version": PIPELINE_RESULT_SCHEMA_VERSION,
            "profile": PIPELINE_PROFILE,
            "canonicalizer_version": PIPELINE_CANONICALIZER_VERSION,
            "passed": self.passed,
            "corpus_fingerprint": self.corpus_fingerprint,
            "profile_fingerprint": self.profile_fingerprint,
            "duration_seconds": self.duration_seconds,
            "case_count": self.case_count,
            "label_count": self.label_count,
            "all_finding_count": self.all_finding_count,
            "adjudicated_prediction_count": self.adjudicated_prediction_count,
            "unadjudicated_finding_count": self.unadjudicated_finding_count,
            "shard_bytes": list(self.shard_bytes),
            "shard_findings": list(self.shard_findings),
            "direct_semantic_sha256": self.direct_semantic_sha256,
            "local_semantic_sha256": list(self.local_semantic_sha256),
            "remote_semantic_sha256": list(self.remote_semantic_sha256),
            "local_runs": self.local_runs,
            "remote_runs": self.remote_runs,
            "remote_request_count": self.remote_request_count,
            "support_module_request_count": self.support_module_request_count,
            "static_discovery_count": self.static_discovery_count,
            "manifest_discovery_count": self.manifest_discovery_count,
            "manifest_only_discovery_count": self.manifest_only_discovery_count,
            "persisted_report_count": self.persisted_report_count,
            "failure_count": self.failure_count,
            "failures": list(self.failures),
            "budgets": {
                "shards": SHARD_COUNT,
                "repeats": REPEAT_COUNT,
                "max_cases": MAX_CASES,
                "max_manifest_bytes": MAX_MANIFEST_BYTES,
                "max_manifest_line_bytes": MAX_MANIFEST_LINE_BYTES,
                "max_gates_bytes": MAX_GATES_BYTES,
                "max_asset_source_bytes": MAX_ASSET_SOURCE_BYTES,
                "max_total_source_bytes": MAX_TOTAL_SOURCE_BYTES,
                "max_shard_source_bytes": MAX_SHARD_SOURCE_BYTES,
                "max_findings_per_shard": MAX_FINDINGS_PER_SHARD,
                "max_total_findings": MAX_TOTAL_FINDINGS,
                "max_remote_requests_per_shard": MAX_REMOTE_REQUESTS_PER_SHARD,
                "max_failures": MAX_FAILURES,
                "max_failure_message_chars": MAX_FAILURE_MESSAGE_CHARS,
                "max_failure_output_bytes": MAX_FAILURE_OUTPUT_BYTES,
                "max_elapsed_seconds": MAX_ELAPSED_SECONDS,
            },
        }


class _Failures:
    def __init__(self) -> None:
        self.items: list[str] = []
        self.count = 0

    def add(self, message: str) -> None:
        self.count += 1
        bounded = _bounded_failure_message(message)
        if len(self.items) < MAX_FAILURES:
            self.items.append(bounded)
        elif len(self.items) == MAX_FAILURES:
            self.items[-1] = _bounded_failure_message(
                f"failure output truncated; total failures exceed {MAX_FAILURES}"
            )


def _bounded_failure_message(message: str) -> str:
    raw = str(message).encode("utf-8", errors="replace")
    ascii_text = (
        raw.decode("utf-8", errors="replace")
        .encode(
            "ascii",
            errors="replace",
        )
        .decode("ascii")
    )
    rendered = "".join(
        character if 0x20 <= ord(character) <= 0x7E and character not in {'"', "\\"} else "?"
        for character in ascii_text
    )
    if len(rendered) <= MAX_FAILURE_MESSAGE_CHARS:
        return rendered
    suffix = "...[truncated]"
    prefix_size = max(0, MAX_FAILURE_MESSAGE_CHARS - len(suffix))
    return rendered[:prefix_size] + suffix


def _semantic_json(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
        default=str,
    )


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_semantic_json(value).encode("ascii")).hexdigest()


def _profile_payload() -> dict[str, Any]:
    return {
        "profile": PIPELINE_PROFILE,
        "schema_version": PIPELINE_RESULT_SCHEMA_VERSION,
        "canonicalizer_version": PIPELINE_CANONICALIZER_VERSION,
        "corpus_fingerprint": EXPECTED_CORPUS_FINGERPRINT,
        "case_count": EXPECTED_CASE_COUNT,
        "label_count": EXPECTED_LABEL_COUNT,
        "all_finding_count": EXPECTED_ALL_FINDING_COUNT,
        "unadjudicated_count": EXPECTED_UNADJUDICATED_COUNT,
        "shard_bytes": EXPECTED_SHARD_BYTES,
        "shard_findings": EXPECTED_SHARD_FINDINGS,
        "shard_adjudicated": EXPECTED_SHARD_ADJUDICATED,
        "shard_unadjudicated": EXPECTED_SHARD_UNADJUDICATED,
        "remote_runtime_cap_passes": EXPECTED_REMOTE_RUNTIME_CAP_PASSES,
        "remote_runtime_cap_unknown": EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN,
        "remote_request_count": EXPECTED_REMOTE_REQUEST_COUNT,
        "support_module_request_count": EXPECTED_SUPPORT_MODULE_REQUEST_COUNT,
        "static_discovery_count": EXPECTED_STATIC_DISCOVERY_COUNT,
        "manifest_discovery_count": EXPECTED_MANIFEST_DISCOVERY_COUNT,
        "manifest_only_discovery_count": EXPECTED_MANIFEST_ONLY_DISCOVERY_COUNT,
        "direct_semantic_sha256": EXPECTED_DIRECT_SEMANTIC_SHA256,
        "gate_profile_fingerprint": EXPECTED_GATE_PROFILE_FINGERPRINT,
        "case_analysis_incomplete": EXPECTED_CASE_ANALYSIS_INCOMPLETE,
        "case_page_analysis_incomplete": EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE,
        "support_stub_sha256": _SUPPORT_STUB_HASH,
        "shard_count": SHARD_COUNT,
        "repeat_count": REPEAT_COUNT,
        "max_cases": MAX_CASES,
        "max_manifest_bytes": MAX_MANIFEST_BYTES,
        "max_manifest_line_bytes": MAX_MANIFEST_LINE_BYTES,
        "max_gates_bytes": MAX_GATES_BYTES,
        "max_asset_source_bytes": MAX_ASSET_SOURCE_BYTES,
        "max_total_source_bytes": MAX_TOTAL_SOURCE_BYTES,
        "max_shard_source_bytes": MAX_SHARD_SOURCE_BYTES,
        "max_findings_per_shard": MAX_FINDINGS_PER_SHARD,
        "max_total_findings": MAX_TOTAL_FINDINGS,
        "max_remote_requests_per_shard": MAX_REMOTE_REQUESTS_PER_SHARD,
        "max_failures": MAX_FAILURES,
        "max_failure_message_chars": MAX_FAILURE_MESSAGE_CHARS,
        "max_failure_output_bytes": MAX_FAILURE_OUTPUT_BYTES,
        "max_elapsed_seconds": MAX_ELAPSED_SECONDS,
        "max_signature_ijson_depth": MAX_SIGNATURE_IJSON_DEPTH,
        "max_signature_ijson_nodes": MAX_SIGNATURE_IJSON_NODES,
        "max_signature_ijson_bytes": MAX_SIGNATURE_IJSON_BYTES,
        "max_ijson_integer": MAX_IJSON_INTEGER,
        "signature_projection": "detector-semantics-v2/strict-ijson",
        "signature_excluded_metadata_keys": sorted(_LANE_DERIVED_METADATA_KEYS),
        "signature_excluded_request_url_fields": sorted(_LANE_DERIVED_REQUEST_URL_FIELDS),
        "remote_fixture": "real-threading-http-server/exact-ephemeral-loopback-origin",
        "remote_fixture_asset_prefix": _REMOTE_FIXTURE_ASSET_PREFIX,
        "analysis_issue_aggregation": _ANALYSIS_ISSUE_AGGREGATION,
        "analysis_issue_comparison": _ANALYSIS_ISSUE_COMPARISON,
        "local_entrypoint": "bundleInspector.cli._run_local_analysis",
        "remote_entrypoint": "bundleInspector.core.orchestrator.BundleInspector.scan",
    }


PIPELINE_PROFILE_FINGERPRINT = _sha256_json(_profile_payload())
EXPECTED_PIPELINE_PROFILE_FINGERPRINT = (
    "cc4ced81c7a1517d39ef9ccdcd38c919c9e3b0e5610fe8ff7f0f7987515b1124"
)


def build_pipeline_shards(cases: Sequence[CorpusCase]) -> tuple[PipelineShard, ...]:
    """Use stable longest-processing-time allocation to bound four shard byte totals."""
    allocations: list[list[CorpusCase]] = [[] for _ in range(SHARD_COUNT)]
    sizes = [0] * SHARD_COUNT
    manifest_order = {case.case_id: index for index, case in enumerate(cases)}
    ordered = sorted(
        cases,
        key=lambda case: (-case.asset.stat().st_size, manifest_order[case.case_id]),
    )
    for case in ordered:
        shard_index = min(range(SHARD_COUNT), key=lambda index: (sizes[index], index))
        allocations[shard_index].append(case)
        sizes[shard_index] += case.asset.stat().st_size
    return tuple(
        PipelineShard(index=index, cases=tuple(group), source_bytes=sizes[index])
        for index, group in enumerate(allocations)
    )


def _preflight_manifest_resources(corpus_root: Path) -> None:
    """Bound manifest and referenced source reads before the validated loader touches them."""
    manifest_path = corpus_root / "manifest.jsonl"
    gates_path = corpus_root / "gates.json"
    try:
        manifest_size = manifest_path.stat().st_size
    except OSError as exc:
        raise PipelineCorpusError("operational manifest is unavailable") from exc
    if manifest_size > MAX_MANIFEST_BYTES:
        raise PipelineCorpusError(
            f"operational manifest byte budget exceeded ({manifest_size} > {MAX_MANIFEST_BYTES})"
        )
    try:
        gates_size = gates_path.stat().st_size
    except OSError as exc:
        raise PipelineCorpusError("operational gate profile is unavailable") from exc
    if gates_size > MAX_GATES_BYTES:
        raise PipelineCorpusError(
            f"operational gate profile byte budget exceeded ({gates_size} > {MAX_GATES_BYTES})"
        )

    source_bytes = 0
    case_count = 0
    try:
        stream = manifest_path.open("rb")
    except OSError as exc:
        raise PipelineCorpusError("operational manifest cannot be opened") from exc
    with stream:
        line_number = 0
        while True:
            raw_line = stream.readline(MAX_MANIFEST_LINE_BYTES + 1)
            if not raw_line:
                break
            line_number += 1
            if len(raw_line) > MAX_MANIFEST_LINE_BYTES:
                raise PipelineCorpusError(
                    f"operational manifest line byte budget exceeded at line {line_number}"
                )
            if not raw_line.strip():
                continue
            case_count += 1
            if case_count > MAX_CASES:
                raise PipelineCorpusError(
                    f"operational case budget exceeded ({case_count} > {MAX_CASES})"
                )
            try:
                raw_case = json.loads(raw_line)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise PipelineCorpusError(
                    f"operational manifest preflight rejected line {line_number}"
                ) from exc
            if not isinstance(raw_case, dict):
                raise PipelineCorpusError(
                    f"operational manifest preflight rejected line {line_number}"
                )
            asset_name = raw_case.get("asset")
            if not isinstance(asset_name, str) or not asset_name.strip():
                raise PipelineCorpusError(
                    f"operational manifest asset is invalid at line {line_number}"
                )
            asset_path = Path(asset_name)
            if asset_path.is_absolute():
                raise PipelineCorpusError(
                    f"operational manifest asset escaped the corpus at line {line_number}"
                )
            try:
                resolved_asset = (corpus_root / asset_path).resolve(strict=True)
                resolved_asset.relative_to(corpus_root)
                asset_size = resolved_asset.stat().st_size
            except (OSError, ValueError) as exc:
                raise PipelineCorpusError(
                    f"operational manifest asset is unavailable at line {line_number}"
                ) from exc
            if not resolved_asset.is_file():
                raise PipelineCorpusError(
                    f"operational manifest asset is not a file at line {line_number}"
                )
            if asset_size > MAX_ASSET_SOURCE_BYTES:
                raise PipelineCorpusError(
                    f"operational asset source byte budget exceeded at line {line_number}"
                )
            source_bytes += asset_size
            if source_bytes > MAX_TOTAL_SOURCE_BYTES:
                raise PipelineCorpusError(
                    "operational total source byte budget exceeded "
                    f"({source_bytes} > {MAX_TOTAL_SOURCE_BYTES})"
                )


def _validate_frozen_profile(
    cases: Sequence[CorpusCase],
) -> tuple[tuple[PipelineShard, ...], int, int]:
    """Reject any corpus drift before detectors, local analysis, or HTTP collection execute."""
    case_count = len(cases)
    if case_count != EXPECTED_CASE_COUNT:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            f"(case count {case_count} != {EXPECTED_CASE_COUNT})"
        )
    label_count = sum(len(case.labels) for case in cases)
    if label_count != EXPECTED_LABEL_COUNT:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            f"(label count {label_count} != {EXPECTED_LABEL_COUNT})"
        )
    total_source_bytes = sum(case.asset.stat().st_size for case in cases)
    if total_source_bytes > MAX_TOTAL_SOURCE_BYTES:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            "(total source byte budget exceeded)"
        )
    shards = build_pipeline_shards(cases)
    shard_bytes = tuple(shard.source_bytes for shard in shards)
    if shard_bytes != EXPECTED_SHARD_BYTES or any(
        size > MAX_SHARD_SOURCE_BYTES for size in shard_bytes
    ):
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            "(deterministic shard allocation changed)"
        )
    fingerprint = _corpus_fingerprint(cases)
    if fingerprint != EXPECTED_CORPUS_FINGERPRINT:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile (fingerprint changed)"
        )
    expected_incomplete_ids = set(EXPECTED_CASE_ANALYSIS_INCOMPLETE)
    actual_incomplete_ids = {case.case_id for case in cases if not case.must_not_be_partial}
    if actual_incomplete_ids != expected_incomplete_ids:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            "(intentional incompleteness case set changed)"
        )
    tagged_incomplete_ids = {case.case_id for case in cases if "expected-incomplete" in case.tags}
    missing_tag_ids = expected_incomplete_ids - tagged_incomplete_ids
    if missing_tag_ids:
        missing_case_id = min(missing_tag_ids)
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            f"({missing_case_id}: expected-incomplete tag missing)"
        )
    if tagged_incomplete_ids != expected_incomplete_ids:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            "(expected-incomplete tag case set changed)"
        )
    unknown_page_ids = set(EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE) - {
        case.case_id for case in cases
    }
    if unknown_page_ids:
        raise PipelineCorpusError(
            "corpus does not match the frozen operational profile "
            f"({min(unknown_page_ids)}: page-script incompleteness names an unknown case)"
        )
    return shards, label_count, total_source_bytes


def _strict_ijson_failure(reason: str) -> PipelineCorpusError:
    return PipelineCorpusError(f"finding semantic projection is not strict I-JSON ({reason})")


def _consume_ijson_node(nodes: list[int]) -> None:
    nodes[0] += 1
    if nodes[0] > MAX_SIGNATURE_IJSON_NODES:
        raise _strict_ijson_failure("node_limit")


def _ijson_ascii_string_size(value: str) -> int:
    size = 2
    for character in value:
        codepoint = ord(character)
        if codepoint in {0x22, 0x5C}:
            size += 2
        elif codepoint in {0x08, 0x09, 0x0A, 0x0C, 0x0D}:
            size += 2
        elif codepoint < 0x20:
            size += 6
        elif codepoint <= 0x7E:
            size += 1
        elif 0xD800 <= codepoint <= 0xDFFF:
            raise _strict_ijson_failure("invalid_unicode")
        elif codepoint <= 0xFFFF:
            size += 6
        else:
            size += 12
        if size > MAX_SIGNATURE_IJSON_BYTES:
            raise _strict_ijson_failure("byte_limit")
    return size


def _strict_ijson_value(
    value: object,
    *,
    depth: int = 0,
    nodes: list[int] | None = None,
) -> object:
    if nodes is None:
        nodes = [0]
    _consume_ijson_node(nodes)
    if depth > MAX_SIGNATURE_IJSON_DEPTH:
        raise _strict_ijson_failure("depth_limit")
    if value is None or type(value) is bool:
        return value
    if type(value) is str:
        _ijson_ascii_string_size(value)
        return value
    if type(value) is int:
        if not -MAX_IJSON_INTEGER <= value <= MAX_IJSON_INTEGER:
            raise _strict_ijson_failure("integer_range")
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise _strict_ijson_failure("non_finite_number")
        return value
    if isinstance(value, Mapping):
        normalized: dict[str, object] = {}
        for key, item in value.items():
            _consume_ijson_node(nodes)
            if type(key) is not str:
                raise _strict_ijson_failure("non_string_mapping_key")
            _ijson_ascii_string_size(key)
            normalized[key] = _strict_ijson_value(
                item,
                depth=depth + 1,
                nodes=nodes,
            )
        return normalized
    if isinstance(value, list):
        if type(value) is not list:
            raise _strict_ijson_failure("unsupported_type")
        return [_strict_ijson_value(item, depth=depth + 1, nodes=nodes) for item in value]
    if isinstance(value, tuple):
        if type(value) is not tuple:
            raise _strict_ijson_failure("unsupported_type")
        return [_strict_ijson_value(item, depth=depth + 1, nodes=nodes) for item in value]
    raise _strict_ijson_failure("unsupported_type")


def _strict_ijson_json(value: object) -> str:
    normalized = _strict_ijson_value(value)
    encoder = json.JSONEncoder(
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    chunks: list[str] = []
    rendered_size = 0
    for chunk in encoder.iterencode(normalized):
        rendered_size += len(chunk)
        if rendered_size > MAX_SIGNATURE_IJSON_BYTES:
            raise _strict_ijson_failure("byte_limit")
        chunks.append(chunk)
    return "".join(chunks)


def _detector_metadata(metadata: object) -> dict[str, object]:
    if not isinstance(metadata, Mapping):
        raise _strict_ijson_failure("metadata_not_mapping")
    projected: dict[str, object] = {}
    max_pairs = (MAX_SIGNATURE_IJSON_NODES - 1) // 2
    for key, value in metadata.items():
        if type(key) is not str:
            raise _strict_ijson_failure("non_string_mapping_key")
        if key in _LANE_DERIVED_METADATA_KEYS:
            continue
        if len(projected) >= max_pairs:
            raise _strict_ijson_failure("node_limit")
        _ijson_ascii_string_size(key)
        projected[key] = (
            _without_page_derived_urls(value) if key == "request_reconstruction"
            else _without_libm_digits(value) if type(value) is float
            else value
        )
    return projected


def _without_libm_digits(value: float) -> float:
    """``value`` without its last digits, which differ between C libraries (``math.log2``)."""
    return float(f"{value:.12g}") if math.isfinite(value) else value


def _without_page_derived_urls(reconstruction: object) -> object:
    """``reconstruction`` without its URL's page-derived absolute entries (canonicalizer 4)."""
    if not isinstance(reconstruction, Mapping):
        return reconstruction
    url = reconstruction.get("url")
    if not isinstance(url, Mapping) or not _LANE_DERIVED_REQUEST_URL_FIELDS & url.keys():
        return reconstruction
    return {
        **reconstruction,
        "url": {
            field: value
            for field, value in url.items()
            if field not in _LANE_DERIVED_REQUEST_URL_FIELDS
        },
    }


def _finding_signature(finding: Finding) -> tuple[object, ...]:
    prediction = Prediction.from_finding(finding)
    try:
        snippet = finding.evidence.snippet.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _strict_ijson_failure("invalid_unicode") from exc
    projection = {
        "rule_id": finding.rule_id,
        "category": prediction.category,
        "subtype": prediction.subtype,
        "value": prediction.value,
        "method": prediction.method,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "title": finding.title,
        "description": finding.description,
        "evidence": {
            "file_hash": finding.evidence.file_hash,
            "line": finding.evidence.line,
            "column": finding.evidence.column,
            "end_line": finding.evidence.end_line,
            "end_column": finding.evidence.end_column,
            "snippet_sha256": hashlib.sha256(snippet).hexdigest(),
            "snippet_lines": finding.evidence.snippet_lines,
            "ast_node_type": finding.evidence.ast_node_type,
            "original_file_url": finding.evidence.original_file_url,
            "original_line": finding.evidence.original_line,
            "original_column": finding.evidence.original_column,
        },
        "tags": sorted(finding.tags),
        "metadata": _detector_metadata(finding.metadata),
        "request_contract": _contract_view(prediction.contract, prediction.method),
    }
    return (_strict_ijson_json(projection),)


def _counter_digest(counter: Counter[tuple[object, ...]]) -> str:
    rows = [{"signature": list(signature), "count": count} for signature, count in counter.items()]
    rows.sort(key=lambda row: _semantic_json(row["signature"]))
    return _sha256_json(rows)


def _combined_digest(
    counters: Mapping[str, Counter[tuple[object, ...]]],
) -> str:
    return _sha256_json(
        {case_id: _counter_digest(counter) for case_id, counter in sorted(counters.items())}
    )


def _direct_findings(case: CorpusCase) -> list[Finding]:
    source = case.asset.read_text(encoding="utf-8")
    parsed = parse_js(source, language_hint=_LANGUAGE_HINTS[case.language])
    if not parsed.success or parsed.ast is None:
        raise PipelineCorpusError(
            f"{case.case_id}: direct parser unavailable "
            f"(backend={parsed.parser_used}, error_count={len(parsed.errors)})"
        )
    file_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    ir = build_ir(parsed.ast, case.asset.as_uri(), file_hash)
    if parsed.partial or parsed.errors or ir.partial or ir.errors:
        raise PipelineCorpusError(
            f"{case.case_id}: direct parser/IR is partial "
            f"(parser_error_count={len(parsed.errors)}, ir_error_count={len(ir.errors)})"
        )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    context = AnalysisContext(
        file_url=case.asset.as_uri(),
        file_hash=file_hash,
        source_content=source,
    )
    findings = engine.analyze(ir, context)
    raw_incomplete = context.metadata.get("analysis_incomplete", [])
    if not isinstance(raw_incomplete, list) or any(
        not isinstance(event, Mapping) for event in raw_incomplete
    ):
        raise PipelineCorpusError(f"{case.case_id}: direct detector incompleteness is malformed")
    incomplete = tuple(dict(event) for event in raw_incomplete)
    expected_incomplete = tuple(
        dict(event) for event in EXPECTED_CASE_ANALYSIS_INCOMPLETE.get(case.case_id, ())
    )
    if incomplete != expected_incomplete:
        if expected_incomplete:
            raise PipelineCorpusError(
                f"{case.case_id}: expected direct detector incompleteness changed"
            )
        raise PipelineCorpusError(f"{case.case_id}: unexpected direct detector incompleteness")
    return findings


def _case_counters(
    cases: Sequence[CorpusCase],
    findings: Sequence[Finding],
    failures: _Failures,
    *,
    lane: str,
) -> tuple[
    dict[str, Counter[tuple[object, ...]]],
    int,
    int,
]:
    by_hash = {case.asset_fingerprint: case for case in cases}
    findings_by_case: dict[str, list[Finding]] = {case.case_id: [] for case in cases}
    for finding in findings:
        case = by_hash.get(finding.evidence.file_hash)
        if case is None:
            failures.add(
                f"{lane}: finding {finding.rule_id!r} references unknown/support "
                f"asset hash {finding.evidence.file_hash!r}"
            )
            continue
        findings_by_case[case.case_id].append(finding)

    counters: dict[str, Counter[tuple[object, ...]]] = {}
    adjudicated = 0
    unadjudicated = 0
    for case in cases:
        case_findings = findings_by_case[case.case_id]
        counters[case.case_id] = Counter(_finding_signature(finding) for finding in case_findings)
        predictions = [
            Prediction.from_finding(finding)
            for finding in case_findings
            if finding.category.value.lower() in case.evaluated_categories
        ]
        adjudicated += len(predictions)
        unadjudicated += len(case_findings) - len(predictions)
        matching = _maximum_matching(case.labels, predictions)
        matched_predictions = set(matching.values())
        for label_index, label in enumerate(case.labels):
            if label_index not in matching:
                failures.add(
                    f"{lane}/{case.case_id}: missed labeled "
                    f"{label.category}/{label.subtype} at label index {label_index}"
                )
        for prediction_index, prediction in enumerate(predictions):
            if prediction_index not in matched_predictions:
                failures.add(
                    f"{lane}/{case.case_id}: unmatched evaluated prediction "
                    f"{prediction.category}/{prediction.subtype} "
                    f"at prediction index {prediction_index}"
                )
        for forbidden_index, forbidden in enumerate(case.forbidden):
            if any(_matches(forbidden, prediction) for prediction in predictions):
                failures.add(
                    f"{lane}/{case.case_id}: forbidden prediction matched "
                    f"{forbidden.category}/{forbidden.subtype} "
                    f"at forbidden index {forbidden_index}"
                )
    return counters, adjudicated, unadjudicated


def _compare_case_counters(
    expected: Mapping[str, Counter[tuple[object, ...]]],
    actual: Mapping[str, Counter[tuple[object, ...]]],
    failures: _Failures,
    *,
    lane: str,
) -> None:
    for case_id in sorted(expected.keys() | actual.keys()):
        expected_counter = expected.get(case_id, Counter())
        actual_counter = actual.get(case_id, Counter())
        if expected_counter == actual_counter:
            continue
        missing = sum((expected_counter - actual_counter).values())
        added = sum((actual_counter - expected_counter).values())
        failures.add(
            f"{lane}/{case_id}: semantic finding mismatch (missing={missing}, added={added})"
        )


def _expected_cap_issue(shard_index: int, *, remote: bool) -> dict[str, Any] | None:
    """The frozen correlation-cap completeness issue of one shard lane, or None for none.

    The local lane caps only the implied same-file clique pass, which is not projected (CMP-02).
    The remote lane additionally caps the runtime pass; its candidates are an unknown lower bound.
    """
    if not remote:
        return None
    runtime_unknown = EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN[shard_index]
    return {
        "code": "correlation_graph_truncated",
        "stage": "correlate",
        "message": _EXPECTED_CAP_MESSAGE,
        "retryable": False,
        "affected_count": runtime_unknown,
        "details": {
            "capped_passes": {"_add_runtime_edges": EXPECTED_REMOTE_RUNTIME_CAP_PASSES[shard_index]},
            "truncated_candidates": 0,
            "truncated_candidates_lower_bound": runtime_unknown,
            "truncated_candidates_unknown": runtime_unknown,
        },
    }


def _expected_analysis_issues(
    shard: PipelineShard, *, remote: bool = False,
) -> list[dict[str, Any]]:
    """The frozen analysis-incompleteness issues of one shard lane, aggregated as reports do.

    A remote lane serves the shard's cases as the scripts of one page, so each case also adds its
    page-script events (``EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE``).
    """
    issues: list[dict[str, Any]] = []
    issues_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for case in shard.cases:
        events = [dict(event) for event in EXPECTED_CASE_ANALYSIS_INCOMPLETE.get(case.case_id, ())]
        if remote:
            events.extend(
                dict(event)
                for event in EXPECTED_CASE_PAGE_ANALYSIS_INCOMPLETE.get(case.case_id, ())
            )
        events.sort(
            key=lambda event: json.dumps(
                event,
                sort_keys=True,
                default=str,
                separators=(",", ":"),
            )
        )
        for details in events:
            component = str(details["component"])
            reason = str(details["reason"])
            code = "rule_analysis_incomplete"
            stage = "analyze"
            message = f"Rule analysis was incomplete ({component}: {reason})"
            key = (code, stage, message)
            existing = issues_by_key.get(key)
            if existing is not None:
                existing["affected_count"] = int(existing["affected_count"]) + 1
                continue
            issue = {
                "code": code,
                "stage": stage,
                "message": message,
                "retryable": False,
                "affected_count": 1,
                "details": details,
            }
            issues.append(issue)
            issues_by_key[key] = issue
    return issues


def _non_negative_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _verify_correlation_cap_contract(
    report: Report,
    issues: Sequence[dict[str, Any]],
    failures: _Failures,
    *,
    lane: str,
) -> str | None:
    """Bind the completeness cap to the closed correlation-quality projection.

    Without a cap issue the marker must report complete, truncation-free correlation; with one
    issue both must carry the same truncation arithmetic. Returns the digest of the bound pair.
    """
    cap_issues = [issue for issue in issues if issue.get("code") == "correlation_graph_truncated"]
    marker = correlation_quality_marker(report)
    if not cap_issues:
        if marker is None:
            failures.add(f"{lane}: correlation quality projection is missing")
            return None
        if (
            marker.get("state") != "complete"
            or marker.get("reason_code") != "correlation_analysis_complete"
            or any(
                marker.get(key) != 0
                for key in (
                    "truncated_candidates",
                    "truncated_candidates_lower_bound",
                    "truncated_candidates_unknown",
                )
            )
        ):
            failures.add(f"{lane}: correlation quality reports truncation without a cap issue")
            return None
        return _sha256_json({"issue": None, "quality": marker})
    if len(cap_issues) != 1:
        return None
    issue = cap_issues[0]
    details = issue.get("details")
    if not isinstance(details, dict) or marker is None:
        failures.add(f"{lane}: correlation cap lacks a valid closed quality projection")
        return None

    affected = _non_negative_int(issue.get("affected_count"))
    exact = _non_negative_int(details.get("truncated_candidates"))
    lower_bound = _non_negative_int(details.get("truncated_candidates_lower_bound"))
    unknown = _non_negative_int(details.get("truncated_candidates_unknown"))
    attempts = _non_negative_int(marker.get("candidate_attempts"))
    emitted = _non_negative_int(marker.get("emitted"))
    duplicate_dropped = _non_negative_int(marker.get("duplicate_dropped"))
    marker_exact = _non_negative_int(marker.get("truncated_candidates"))
    marker_lower_bound = _non_negative_int(marker.get("truncated_candidates_lower_bound"))
    marker_unknown = _non_negative_int(marker.get("truncated_candidates_unknown"))
    counts = (
        affected,
        exact,
        lower_bound,
        unknown,
        attempts,
        emitted,
        duplicate_dropped,
        marker_exact,
        marker_lower_bound,
        marker_unknown,
    )
    if any(value is None for value in counts):
        failures.add(f"{lane}: correlation cap quality counters are invalid")
        return None

    assert affected is not None
    assert exact is not None
    assert lower_bound is not None
    assert unknown is not None
    assert attempts is not None
    assert emitted is not None
    assert duplicate_dropped is not None
    assert marker_exact is not None
    assert marker_lower_bound is not None
    assert marker_unknown is not None
    valid = (
        issue.get("code") == "correlation_graph_truncated"
        and issue.get("stage") == "correlate"
        and issue.get("retryable") is False
        and marker.get("state") == "truncated"
        and marker.get("reason_code") == "correlation_graph_truncated"
        and affected == lower_bound
        and exact + unknown == lower_bound
        and attempts == emitted + duplicate_dropped
        and (marker_exact, marker_lower_bound, marker_unknown) == (exact, lower_bound, unknown)
    )
    if not valid:
        failures.add(f"{lane}: completeness and correlation quality cap arithmetic differ")
        return None
    return _sha256_json({"issue": issue, "quality": marker})


def _scan_config(root: Path, job_id: str) -> Config:
    config = Config(
        cache_dir=root / "c",
        temp_dir=root / "t",
        job_id=job_id,
        crawler=CrawlerConfig(
            max_depth=0,
            max_pages=1,
            max_js_files=1_000,
            rate_limit=0,
            max_concurrent=10,
            request_timeout=5,
            use_headless=False,
            explore_routes=False,
            max_retries=0,
            retry_delay=0,
            max_file_size=1024 * 1024,
        ),
    )
    config.parser.beautify = False
    config.parser.resolve_sourcemaps = False
    config.ensure_dirs()
    return config


def _duplicate_count(values: Sequence[str]) -> int:
    return len(values) - len(set(values))


def _record_duplicate_report_ids(
    report: Report,
    failures: _Failures,
    *,
    lane: str,
    side: str,
) -> None:
    collections = {
        "asset": [asset.id for asset in report.assets],
        "finding": [finding.id for finding in report.findings],
        "correlation": [correlation.id for correlation in report.correlations],
        "cluster": [cluster.id for cluster in report.clusters],
    }
    for kind, values in collections.items():
        duplicates = _duplicate_count(values)
        if duplicates:
            failures.add(
                f"{lane}: {side} report contains duplicate {kind} IDs "
                f"(duplicate_count={duplicates})"
            )
    duplicate_finding_links = sum(
        _duplicate_count(finding.correlation_ids) for finding in report.findings
    )
    if duplicate_finding_links:
        failures.add(
            f"{lane}: {side} report contains duplicate per-finding correlation IDs "
            f"(duplicate_count={duplicate_finding_links})"
        )
    duplicate_cluster_links = sum(
        _duplicate_count(cluster.finding_ids) for cluster in report.clusters
    )
    if duplicate_cluster_links:
        failures.add(
            f"{lane}: {side} report contains duplicate per-cluster finding IDs "
            f"(duplicate_count={duplicate_cluster_links})"
        )
    finding_ids = set(collections["finding"])
    cluster_ids = set(collections["cluster"])
    invalid_edge_references = sum(
        correlation.source_finding_id not in finding_ids
        or correlation.target_finding_id not in finding_ids
        for correlation in report.correlations
    )
    if invalid_edge_references:
        failures.add(
            f"{lane}: {side} report contains invalid correlation endpoints "
            f"(invalid_count={invalid_edge_references})"
        )
    invalid_finding_links = sum(
        related_id not in finding_ids or related_id == finding.id
        for finding in report.findings
        for related_id in finding.correlation_ids
    )
    if invalid_finding_links:
        failures.add(
            f"{lane}: {side} report contains invalid finding correlation references "
            f"(invalid_count={invalid_finding_links})"
        )
    invalid_cluster_links = sum(
        finding_id not in finding_ids
        for cluster in report.clusters
        for finding_id in cluster.finding_ids
    )
    cluster_findings = {cluster.id: set(cluster.finding_ids) for cluster in report.clusters}
    invalid_cluster_bindings = sum(
        finding.cluster_id not in cluster_ids
        or finding.id not in cluster_findings.get(finding.cluster_id, set())
        for finding in report.findings
        if finding.cluster_id is not None
    )
    if invalid_cluster_links or invalid_cluster_bindings:
        failures.add(
            f"{lane}: {side} report contains invalid cluster references "
            f"(invalid_count={invalid_cluster_links + invalid_cluster_bindings})"
        )


def _trusted_join_projection(report: Report) -> dict[str, object]:
    report_context = report.dashboard_join_context
    return {
        "report": (report_context.model_dump(mode="json") if report_context is not None else None),
        "findings": [
            (
                finding.dashboard_join_context.model_dump(mode="json")
                if finding.dashboard_join_context is not None
                else None
            )
            for finding in report.findings
        ],
    }


def _compare_persisted_structure(
    returned: Report,
    stored: Report,
    failures: _Failures,
    *,
    lane: str,
) -> object | None:
    """Compare every ordinary stored field after applying the one permitted sanitizer transform."""
    _record_duplicate_report_ids(returned, failures, lane=lane, side="returned")
    _record_duplicate_report_ids(stored, failures, lane=lane, side="persisted")
    try:
        expected, prepared_authority = prepare_sanitized_source_redaction_authority(
            snapshot_report_for_storage(returned)
        )
        expected_payload = expected.model_dump(mode="json")
        stored_payload = stored.model_dump(mode="json")
    except (TypeError, ValueError, RuntimeError) as exc:
        failures.add(f"{lane}: persisted full structured projection failed ({type(exc).__name__})")
        return None
    if expected_payload != stored_payload:
        failures.add(
            f"{lane}: persisted full structured projection differs "
            f"(expected_sha256={_sha256_json(expected_payload)}, "
            f"actual_sha256={_sha256_json(stored_payload)})"
        )
    expected_join = _trusted_join_projection(expected)
    stored_join = _trusted_join_projection(stored)
    if expected_join != stored_join:
        failures.add(
            f"{lane}: persisted trusted join projection differs "
            f"(expected_sha256={_sha256_json(expected_join)}, "
            f"actual_sha256={_sha256_json(stored_join)})"
        )
    return prepared_authority


def _verify_source_redaction_authority(
    prepared: object | None,
    stored: Report,
    failures: _Failures,
    *,
    lane: str,
) -> None:
    authority = stored.source_redaction_authority
    if prepared is None:
        if authority is not None:
            failures.add(f"{lane}: unexpected persisted source-redaction authority")
        return
    if authority is None:
        failures.add(f"{lane}: persisted source-redaction authority is unavailable")
        return
    expected_structure = source_redaction_authority_structure(prepared)
    actual_structure = source_redaction_authority_structure(authority)
    if (
        expected_structure is None
        or actual_structure is None
        or actual_structure != expected_structure
    ):
        failures.add(f"{lane}: persisted source-redaction authority projection differs")


async def _persisted_report(
    report: Report,
    config: Config,
    failures: _Failures,
    *,
    lane: str,
) -> Report | None:
    if not is_canonical_report(report):
        failures.add(f"{lane}: returned report is not canonical")
    if report.source_redaction_authority is not None:
        failures.add(f"{lane}: returned in-memory report unexpectedly carries storage authority")
    repository = JobRepository(config.cache_dir)
    try:
        report_ids = await repository.list_report_ids(report.job_id, "local")
        snapshot = await repository.get_report_snapshot(
            report.job_id,
            "local",
            report_id=report.id,
        )
        repeated_snapshot = await repository.get_report_snapshot(
            report.job_id,
            "local",
            report_id=report.id,
        )
    except Exception as exc:
        failures.add(f"{lane}: authenticated persisted report read failed ({type(exc).__name__})")
        return None
    if report_ids != [report.id]:
        failures.add(
            f"{lane}: persistence must contain exactly the returned report ID "
            f"(report_count={len(report_ids)})"
        )
    if snapshot is None:
        failures.add(f"{lane}: authenticated persisted report is unavailable")
        return None
    if repeated_snapshot is None:
        failures.add(f"{lane}: repeated authenticated persisted report is unavailable")
        return None
    stored, generation = snapshot
    repeated_stored, repeated_generation = repeated_snapshot
    if (
        generation != repeated_generation
        or stored.model_dump(mode="json") != repeated_stored.model_dump(mode="json")
        or stored.source_redaction_authority != repeated_stored.source_redaction_authority
        or _trusted_join_projection(stored) != _trusted_join_projection(repeated_stored)
    ):
        failures.add(f"{lane}: repeated authenticated persistence snapshot is unstable")
    if not is_canonical_report(stored):
        failures.add(f"{lane}: persisted report is not canonical")
    prepared_authority = _compare_persisted_structure(
        report,
        stored,
        failures,
        lane=lane,
    )
    _verify_source_redaction_authority(
        prepared_authority,
        stored,
        failures,
        lane=lane,
    )
    expected_secrets = Counter(
        (finding.id, finding.extracted_value)
        for finding in report.findings if finding.category is Category.SECRET
    )
    persisted_secrets = Counter(
        (finding.id, finding.extracted_value)
        for finding in stored.findings if finding.category is Category.SECRET
    )
    if persisted_secrets != expected_secrets:
        failures.add(f"{lane}: persisted original secret values differ")
    return stored


async def _verify_report(
    report: Report,
    config: Config,
    shard: PipelineShard,
    direct_counters: Mapping[str, Counter[tuple[object, ...]]],
    failures: _Failures,
    *,
    lane: str,
    remote: bool = False,
    support_hashes: frozenset[str] = frozenset(),
) -> tuple[
    str,
    dict[str, Counter[tuple[object, ...]]],
    int,
    int,
    bool,
    str | None,
]:
    labeled_hashes = {case.asset_fingerprint for case in shard.cases}
    expected_hashes = labeled_hashes | set(support_hashes)
    actual_hashes = {asset.content_hash for asset in report.assets}
    if actual_hashes != expected_hashes or len(report.assets) != len(expected_hashes):
        failures.add(
            f"{lane}: asset set mismatch or support-stub leakage "
            f"(expected={len(expected_hashes)}, actual={len(report.assets)}, "
            f"unknown={sorted(actual_hashes - expected_hashes)})"
        )
    for asset in report.assets:
        if not asset.parse_success or asset.parse_errors:
            failures.add(
                f"{lane}: asset {asset.content_hash!r} did not parse fully "
                f"(success={asset.parse_success}, error_count={len(asset.parse_errors)})"
            )
    if any(finding.evidence.file_hash in support_hashes for finding in report.findings):
        failures.add(f"{lane}: a support stub leaked into scanner findings")
    if report.errors:
        failures.add(f"{lane}: report errors are not empty (error_count={len(report.errors)})")
    if report.summary.total_js_files != len(expected_hashes):
        failures.add(f"{lane}: summary JS asset count is not exact")
    if report.summary.total_findings != len(report.findings):
        failures.add(f"{lane}: summary finding count is not exact")
    if len(report.findings) > MAX_FINDINGS_PER_SHARD:
        failures.add(
            f"{lane}: finding budget exceeded ({len(report.findings)} > {MAX_FINDINGS_PER_SHARD})"
        )
    if len(report.findings) != EXPECTED_SHARD_FINDINGS[shard.index]:
        failures.add(
            f"{lane}: finding count changed "
            f"({len(report.findings)} != {EXPECTED_SHARD_FINDINGS[shard.index]})"
        )
    issues = [issue.model_dump(mode="json") for issue in report.completeness.issues]
    expected_cap = _expected_cap_issue(shard.index, remote=remote)
    expected_issue = [
        *_expected_analysis_issues(shard, remote=remote),
        *([expected_cap] if expected_cap is not None else []),
    ]
    # Isolated workers may complete in either order. Preserve every issue field
    # and duplicate while ignoring only that scheduling-dependent list order.
    expected_status = "partial" if expected_issue else "complete"
    if report.completeness.status.value != expected_status or Counter(
        _semantic_json(issue) for issue in issues
    ) != Counter(_semantic_json(issue) for issue in expected_issue):
        failures.add(
            f"{lane}: completeness differs from the exact expected issue set; "
            f"actual_count={len(issues)}, actual_sha256={_sha256_json(issues)}"
        )
    cap_projection_sha256 = _verify_correlation_cap_contract(
        report,
        issues,
        failures,
        lane=lane,
    )
    counters, adjudicated, unadjudicated = _case_counters(
        shard.cases,
        report.findings,
        failures,
        lane=lane,
    )
    expected_subset = {case.case_id: direct_counters[case.case_id] for case in shard.cases}
    _compare_case_counters(expected_subset, counters, failures, lane=lane)
    if adjudicated != EXPECTED_SHARD_ADJUDICATED[shard.index]:
        failures.add(
            f"{lane}: adjudicated prediction count changed "
            f"({adjudicated} != {EXPECTED_SHARD_ADJUDICATED[shard.index]})"
        )
    if unadjudicated != EXPECTED_SHARD_UNADJUDICATED[shard.index]:
        failures.add(
            f"{lane}: unadjudicated finding count changed "
            f"({unadjudicated} != {EXPECTED_SHARD_UNADJUDICATED[shard.index]})"
        )
    stored = await _persisted_report(report, config, failures, lane=lane)
    return (
        _combined_digest(counters),
        counters,
        adjudicated,
        unadjudicated,
        stored is not None,
        cap_projection_sha256,
    )


class _FixtureHTTPServer:
    """Real HTTP fixture that serves only corpus assets and expected collector probes."""

    def __init__(self, shard: PipelineShard, *, reverse: bool):
        ordered = list(shard.cases)
        if reverse:
            ordered.reverse()
        self.shard = shard
        self.manifest_only = min(ordered, key=lambda case: case.case_id)
        static_cases = [case for case in ordered if case is not self.manifest_only]
        self.manifest_duplicate = min(static_cases, key=lambda case: case.case_id)
        self.asset_paths = {
            f"{_REMOTE_FIXTURE_ASSET_PREFIX}/{case.case_id}{case.asset.suffix}": case
            for case in shard.cases
        }
        static_paths = [
            path for path, case in self.asset_paths.items() if case is not self.manifest_only
        ]
        if reverse:
            static_paths.reverse()
        self.index_body = (
            "<!doctype html><html><head>"
            + "".join(f'<script src="{path}"></script>' for path in static_paths)
            + "</head><body></body></html>"
        ).encode("utf-8")
        manifest_paths = [
            path
            for path, case in self.asset_paths.items()
            if case.case_id
            in {
                self.manifest_only.case_id,
                self.manifest_duplicate.case_id,
            }
        ]
        self.manifest_body = json.dumps(
            {"files": manifest_paths},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.support_paths = self._support_paths()
        self.requests: Counter[str] = Counter()
        self.unexpected_paths: list[str] = []
        self._state_lock = threading.Lock()
        self._server = ThreadingHTTPServer((_LOOPBACK_HOST, 0), self._handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"pipeline-corpus-shard-{shard.index}",
            daemon=True,
        )

    def _support_paths(self) -> frozenset[str]:
        paths: set[str] = set()
        for asset_path, case in self.asset_paths.items():
            source = case.asset.read_text(encoding="utf-8")
            parsed = parse_js(source, language_hint=_LANGUAGE_HINTS[case.language])
            if not parsed.success or parsed.ast is None:
                raise PipelineCorpusError(
                    f"{case.case_id}: cannot derive fixture dependency support paths"
                )
            ir = build_ir(parsed.ast, f"http://fixture.invalid{asset_path}", case.asset_fingerprint)
            for declaration in ir.imports:
                imported = declaration.source.strip()
                if not imported.startswith((".", "/")):
                    continue
                resolved = urljoin(f"http://fixture.invalid{asset_path}", imported)
                path = urlsplit(resolved).path
                if path and path not in self.asset_paths:
                    paths.add(path)
        return frozenset(paths)

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def seed_url(self) -> str:
        return f"http://{_LOOPBACK_HOST}:{self.port}/index.html"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        fixture = self
        support_paths = set(ManifestCollector.MANIFEST_PATHS) | set(ManifestCollector.CHUNK_DIRS)

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle_get(self) -> None:
                path = urlsplit(self.path).path
                with fixture._state_lock:
                    fixture.requests[path] += 1
                status = 200
                if path == "/index.html":
                    body = fixture.index_body
                    content_type = "text/html; charset=utf-8"
                elif path == "/asset-manifest.json":
                    body = fixture.manifest_body
                    content_type = "application/json"
                elif path in fixture.asset_paths:
                    body = fixture.asset_paths[path].asset.read_bytes()
                    content_type = "application/javascript"
                elif path in fixture.support_paths:
                    body = _SUPPORT_STUB
                    content_type = "application/javascript"
                else:
                    status = 404
                    body = b"not found"
                    content_type = "text/plain"
                    if path not in support_paths:
                        with fixture._state_lock:
                            fixture.unexpected_paths.append(path)
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        # BaseHTTPRequestHandler dispatches by this exact external protocol name.
        Handler = type(
            "Handler",
            (_Handler,),
            {"do_GET": _Handler._handle_get},
        )
        return Handler

    def __enter__(self) -> _FixtureHTTPServer:
        self._thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def _verify_remote_discovery(
    report: Report,
    fixture: _FixtureHTTPServer,
    failures: _Failures,
    *,
    lane: str,
) -> tuple[int, int, int]:
    if fixture.unexpected_paths:
        failures.add(
            f"{lane}: unexpected support request paths (path_count={len(fixture.unexpected_paths)})"
        )
    request_count = sum(fixture.requests.values())
    if request_count > MAX_REMOTE_REQUESTS_PER_SHARD:
        failures.add(
            f"{lane}: remote request budget exceeded "
            f"({request_count} > {MAX_REMOTE_REQUESTS_PER_SHARD})"
        )
    if fixture.requests["/index.html"] != 1:
        failures.add(f"{lane}: StaticCollector did not fetch the seed exactly once")
    if fixture.requests["/asset-manifest.json"] != 1:
        failures.add(f"{lane}: ManifestCollector did not fetch the manifest exactly once")
    if any(fixture.requests[path] != 1 for path in fixture.asset_paths):
        failures.add(f"{lane}: remote assets were not downloaded exactly once")
    if any(fixture.requests[path] != 1 for path in fixture.support_paths):
        failures.add(f"{lane}: dependency support modules were not downloaded exactly once")

    labeled_hashes = {case.asset_fingerprint for case in fixture.asset_paths.values()}
    assets_by_hash = {
        asset.content_hash: asset for asset in report.assets if asset.content_hash in labeled_hashes
    }
    provenance_methods = {
        content_hash: {entry.method for entry in asset.provenance}
        for content_hash, asset in assets_by_hash.items()
    }
    static_hashes = {
        content_hash
        for content_hash, methods in provenance_methods.items()
        if LoadMethod.SCRIPT_TAG in methods
    }
    manifest_hashes = {
        content_hash
        for content_hash, methods in provenance_methods.items()
        if LoadMethod.MANIFEST in methods
    }
    manifest_only_hashes = manifest_hashes - static_hashes
    expected_manifest_only = {fixture.manifest_only.asset_fingerprint}
    expected_manifest = {
        fixture.manifest_only.asset_fingerprint,
        fixture.manifest_duplicate.asset_fingerprint,
    }
    expected_static = labeled_hashes - expected_manifest_only
    if assets_by_hash.keys() != labeled_hashes:
        failures.add(
            f"{lane}: labeled provenance asset coverage is incomplete "
            f"(actual={len(assets_by_hash)}, expected={len(labeled_hashes)})"
        )
    if static_hashes != expected_static:
        failures.add(
            f"{lane}: StaticCollector provenance differs "
            f"(actual={len(static_hashes)}, expected={len(expected_static)})"
        )
    if manifest_hashes != expected_manifest:
        failures.add(
            f"{lane}: ManifestCollector provenance differs "
            f"(actual={len(manifest_hashes)}, expected={len(expected_manifest)})"
        )
    if manifest_only_hashes != expected_manifest_only:
        failures.add(
            f"{lane}: manifest-only provenance differs "
            f"(actual={len(manifest_only_hashes)}, expected=1)"
        )
    return len(static_hashes), len(manifest_hashes), len(manifest_only_hashes)


async def _run_pipeline_corpus(
    corpus_root: Path,
    work_root: Path,
) -> PipelineValidationResult:
    started = time.perf_counter()
    failures = _Failures()
    _preflight_manifest_resources(corpus_root)
    try:
        cases = load_manifest(corpus_root)
    except CorpusError as exc:
        raise PipelineCorpusError(str(exc)) from exc
    shards, label_count, _total_source_bytes = _validate_frozen_profile(cases)
    try:
        direct_metrics = run_corpus(
            corpus_root,
            gates_path=corpus_root / "gates.json",
            required_gate_keys=RELEASE_GATE_KEYS,
        )
    except CorpusError as exc:
        raise PipelineCorpusError(str(exc)) from exc
    if not direct_metrics.passed:
        failures.add("direct labeled corpus release gates did not pass")
    if direct_metrics.corpus_fingerprint != EXPECTED_CORPUS_FINGERPRINT:
        failures.add(
            "public corpus fingerprint changed: "
            f"{direct_metrics.corpus_fingerprint} != {EXPECTED_CORPUS_FINGERPRINT}"
        )
    if direct_metrics.gate_profile_fingerprint != EXPECTED_GATE_PROFILE_FINGERPRINT:
        failures.add("public corpus release gate profile fingerprint changed")
    shard_bytes = tuple(shard.source_bytes for shard in shards)

    direct_counters: dict[str, Counter[tuple[object, ...]]] = {}
    direct_adjudicated = 0
    direct_unadjudicated = 0
    direct_findings_by_shard: list[int] = []
    for shard in shards:
        shard_findings: list[Finding] = []
        for case in shard.cases:
            case_findings = _direct_findings(case)
            shard_findings.extend(case_findings)
        counters, adjudicated, unadjudicated = _case_counters(
            shard.cases,
            shard_findings,
            failures,
            lane=f"direct/s{shard.index}",
        )
        direct_counters.update(counters)
        direct_adjudicated += adjudicated
        direct_unadjudicated += unadjudicated
        direct_findings_by_shard.append(len(shard_findings))
    all_finding_count = sum(direct_findings_by_shard)
    if tuple(direct_findings_by_shard) != EXPECTED_SHARD_FINDINGS:
        failures.add(f"direct shard finding counters changed: {direct_findings_by_shard}")
    if all_finding_count != EXPECTED_ALL_FINDING_COUNT:
        failures.add(
            f"direct all-category finding count changed "
            f"({all_finding_count} != {EXPECTED_ALL_FINDING_COUNT})"
        )
    if all_finding_count > MAX_TOTAL_FINDINGS:
        failures.add(f"total finding budget exceeded ({all_finding_count} > {MAX_TOTAL_FINDINGS})")
    if direct_adjudicated != EXPECTED_LABEL_COUNT:
        failures.add(
            f"direct adjudicated count changed ({direct_adjudicated} != {EXPECTED_LABEL_COUNT})"
        )
    if direct_unadjudicated != EXPECTED_UNADJUDICATED_COUNT:
        failures.add(
            f"direct unadjudicated count changed "
            f"({direct_unadjudicated} != {EXPECTED_UNADJUDICATED_COUNT})"
        )
    direct_digest = _combined_digest(direct_counters)
    if direct_digest != EXPECTED_DIRECT_SEMANTIC_SHA256:
        failures.add("direct semantic digest differs from the frozen canonicalizer oracle")

    # Atomic artifact/report names include full SHA-256 values. Keep the validation-owned
    # prefix shallow so those legitimate names remain below the legacy Windows path ceiling
    # even when pytest or CI supplies a comparatively long work root.
    run_root = Path(tempfile.mkdtemp(prefix="p", dir=work_root))
    local_digests: list[str] = []
    remote_digests: list[str] = []
    remote_request_count = 0
    support_module_request_count = 0
    static_discovery_count = 0
    manifest_discovery_count = 0
    manifest_only_discovery_count = 0
    persisted_report_count = 0
    local_cap_projections: dict[int, list[str | None]] = {shard.index: [] for shard in shards}
    remote_cap_projections: dict[int, list[str | None]] = {shard.index: [] for shard in shards}

    for repeat in range(REPEAT_COUNT):
        local_repeat_counters: dict[str, Counter[tuple[object, ...]]] = {}
        remote_repeat_counters: dict[str, Counter[tuple[object, ...]]] = {}
        for shard in shards:
            ordered_cases = list(shard.cases)
            if repeat % 2:
                ordered_cases.reverse()
            local_lane = f"local/r{repeat}/s{shard.index}"
            local_config = _scan_config(
                run_root / f"l{repeat}{shard.index}",
                "j",
            )
            local_report = await _run_local_analysis(
                paths=[str(case.asset) for case in ordered_cases],
                recursive=False,
                include_json=False,
                verbose=False,
                quiet=True,
                config=local_config,
            )
            assert type(local_report) is Report
            (
                local_shard_digest,
                local_shard_counters,
                _local_adjudicated,
                _local_unadjudicated,
                local_persisted,
                local_cap_projection,
            ) = await _verify_report(
                local_report,
                local_config,
                shard,
                direct_counters,
                failures,
                lane=local_lane,
            )
            if local_persisted:
                persisted_report_count += 1
            local_cap_projections[shard.index].append(local_cap_projection)
            local_repeat_counters.update(local_shard_counters)
            if local_shard_digest != _combined_digest(
                {case.case_id: direct_counters[case.case_id] for case in shard.cases}
            ):
                failures.add(f"{local_lane}: shard semantic digest differs from direct")

            remote_lane = f"remote/r{repeat}/s{shard.index}"
            remote_config = _scan_config(
                run_root / f"r{repeat}{shard.index}",
                "j",
            )
            with _FixtureHTTPServer(shard, reverse=bool(repeat % 2)) as fixture:
                remote_report = await BundleInspector(remote_config).scan([fixture.seed_url])
                assert type(remote_report) is Report
                static_count, manifest_count, manifest_only_count = _verify_remote_discovery(
                    remote_report,
                    fixture,
                    failures,
                    lane=remote_lane,
                )
                remote_request_count += sum(fixture.requests.values())
                support_module_request_count += sum(
                    fixture.requests[path] for path in fixture.support_paths
                )
                static_discovery_count += static_count
                manifest_discovery_count += manifest_count
                manifest_only_discovery_count += manifest_only_count
            (
                remote_shard_digest,
                remote_shard_counters,
                _remote_adjudicated,
                _remote_unadjudicated,
                remote_persisted,
                remote_cap_projection,
            ) = await _verify_report(
                remote_report,
                remote_config,
                shard,
                direct_counters,
                failures,
                lane=remote_lane,
                remote=True,
                support_hashes=(
                    frozenset({_SUPPORT_STUB_HASH}) if fixture.support_paths else frozenset()
                ),
            )
            if remote_persisted:
                persisted_report_count += 1
            remote_cap_projections[shard.index].append(remote_cap_projection)
            remote_repeat_counters.update(remote_shard_counters)
            if remote_shard_digest != _combined_digest(
                {case.case_id: direct_counters[case.case_id] for case in shard.cases}
            ):
                failures.add(f"{remote_lane}: shard semantic digest differs from direct")

        local_digest = _combined_digest(local_repeat_counters)
        remote_digest = _combined_digest(remote_repeat_counters)
        local_digests.append(local_digest)
        remote_digests.append(remote_digest)
        if local_digest != direct_digest:
            failures.add(f"local/r{repeat}: complete semantic digest differs from direct")
        if remote_digest != direct_digest:
            failures.add(f"remote/r{repeat}: complete semantic digest differs from direct")

    if len(set(local_digests)) != 1:
        failures.add("local pipeline is not invariant to the repeated reversed input order")
    if len(set(remote_digests)) != 1:
        failures.add("remote pipeline is not invariant to the repeated reversed script order")
    for lane, projections in (
        ("local", local_cap_projections),
        ("remote", remote_cap_projections),
    ):
        for shard_index, values in sorted(projections.items()):
            if (
                len(values) != REPEAT_COUNT
                or any(value is None for value in values)
                or len(set(values)) != 1
            ):
                failures.add(
                    f"{lane}/s{shard_index}: correlation cap/quality projection "
                    "is not invariant to reversed discovery order"
                )

    duration = time.perf_counter() - started
    if MAX_ELAPSED_SECONDS is not None and duration > MAX_ELAPSED_SECONDS:
        failures.add(f"elapsed-time budget exceeded ({duration:.3f} > {MAX_ELAPSED_SECONDS})")
    expected_persisted = SHARD_COUNT * REPEAT_COUNT * 2
    if remote_request_count != EXPECTED_REMOTE_REQUEST_COUNT:
        failures.add(
            f"remote request count changed "
            f"({remote_request_count} != {EXPECTED_REMOTE_REQUEST_COUNT})"
        )
    if support_module_request_count != EXPECTED_SUPPORT_MODULE_REQUEST_COUNT:
        failures.add(
            f"support module request count changed "
            f"({support_module_request_count} != "
            f"{EXPECTED_SUPPORT_MODULE_REQUEST_COUNT})"
        )
    if static_discovery_count != EXPECTED_STATIC_DISCOVERY_COUNT:
        failures.add(
            "observed StaticCollector discovery count changed "
            f"({static_discovery_count} != {EXPECTED_STATIC_DISCOVERY_COUNT})"
        )
    if manifest_discovery_count != EXPECTED_MANIFEST_DISCOVERY_COUNT:
        failures.add(
            "observed ManifestCollector discovery count changed "
            f"({manifest_discovery_count} != {EXPECTED_MANIFEST_DISCOVERY_COUNT})"
        )
    if manifest_only_discovery_count != EXPECTED_MANIFEST_ONLY_DISCOVERY_COUNT:
        failures.add(
            "observed manifest-only discovery count changed "
            f"({manifest_only_discovery_count} != "
            f"{EXPECTED_MANIFEST_ONLY_DISCOVERY_COUNT})"
        )
    if persisted_report_count != expected_persisted:
        failures.add(
            f"persisted report count is incomplete "
            f"({persisted_report_count} != {expected_persisted})"
        )
    return PipelineValidationResult(
        passed=failures.count == 0,
        corpus_fingerprint=direct_metrics.corpus_fingerprint,
        profile_fingerprint=PIPELINE_PROFILE_FINGERPRINT,
        duration_seconds=round(duration, 6),
        case_count=len(cases),
        label_count=label_count,
        all_finding_count=all_finding_count,
        adjudicated_prediction_count=direct_adjudicated,
        unadjudicated_finding_count=direct_unadjudicated,
        shard_bytes=shard_bytes,
        shard_findings=tuple(direct_findings_by_shard),
        direct_semantic_sha256=direct_digest,
        local_semantic_sha256=tuple(local_digests),
        remote_semantic_sha256=tuple(remote_digests),
        local_runs=SHARD_COUNT * REPEAT_COUNT,
        remote_runs=SHARD_COUNT * REPEAT_COUNT,
        remote_request_count=remote_request_count,
        support_module_request_count=support_module_request_count,
        static_discovery_count=static_discovery_count,
        manifest_discovery_count=manifest_discovery_count,
        manifest_only_discovery_count=manifest_only_discovery_count,
        persisted_report_count=persisted_report_count,
        failures=failures.items,
        failure_count=failures.count,
    )


async def run_pipeline_corpus(
    corpus_root: Path,
    work_root: Path,
) -> PipelineValidationResult:
    """Run the frozen operational profile without a repository-imposed elapsed cutoff."""
    if PIPELINE_PROFILE_FINGERPRINT != EXPECTED_PIPELINE_PROFILE_FINGERPRINT:
        raise PipelineCorpusError(
            "operational profile fingerprint differs from its literal trust anchor"
        )
    resolved_corpus = corpus_root.resolve()
    resolved_work = work_root.resolve()
    resolved_work.mkdir(parents=True, exist_ok=True)
    if MAX_ELAPSED_SECONDS is None:
        return await _run_pipeline_corpus(resolved_corpus, resolved_work)
    try:
        return await asyncio.wait_for(
            _run_pipeline_corpus(resolved_corpus, resolved_work),
            timeout=MAX_ELAPSED_SECONDS + 5,
        )
    except asyncio.TimeoutError as exc:
        raise PipelineCorpusError(
            f"pipeline corpus exceeded its {MAX_ELAPSED_SECONDS:g}-second budget"
        ) from exc


def run_pipeline_corpus_sync(
    corpus_root: Path,
    work_root: Path,
) -> PipelineValidationResult:
    """Synchronous entry point for scripts and CI."""
    return asyncio.run(run_pipeline_corpus(corpus_root, work_root))
