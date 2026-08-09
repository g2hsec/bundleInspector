"""Release documentation must describe executable runtime and governance contracts."""

import hashlib
import json
import re
from pathlib import Path

from bundleInspector.config import (
    AuthConfig,
    Config,
    CrawlerConfig,
    OutputConfig,
    ParserConfig,
    RuleConfig,
    ScopeConfig,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_MODELS = (
    Config,
    ScopeConfig,
    AuthConfig,
    CrawlerConfig,
    ParserConfig,
    RuleConfig,
    OutputConfig,
)
MCP_TOOLS = {"list_jobs", "get_job_status", "get_report_page"}
MCP_PAGE_KINDS = {"findings", "assets", "correlations", "clusters"}
PRIVILEGED_PASSIVE_TOOLS = {
    "list_authorized_analyses",
    "get_analysis_manifest",
    "query_findings",
    "get_finding_context",
    "get_completeness",
    "plan_source_disclosure",
    "get_source_slice",
    "cancel_source_disclosure_plan",
    "get_provenance",
    "get_correlation_neighborhood",
    "get_request_contract",
    "get_flow_path",
}
PRIVILEGED_COLLABORATION_TOOLS = {
    "create_validation_handoff",
    "get_collaboration_manifest",
    "append_validation_evidence",
    "query_validation_evidence",
    "append_feedback_assessment",
    "get_feedback_overlay",
}


def _read(relative: str) -> str:
    return (REPO_ROOT / relative).read_text(encoding="utf-8")


def _read_bytes(relative: str) -> bytes:
    return (REPO_ROOT / relative).read_bytes()


def _squash(value: str) -> str:
    return " ".join(value.split())


def _markdown_heading_levels(document: str) -> list[int]:
    """Return ATX heading levels while ignoring fenced code blocks."""
    levels: list[int] = []
    fence: tuple[str, int] | None = None
    for line in document.splitlines():
        candidate = line.lstrip(" ")
        indent = len(line) - len(candidate)
        fence_match = (
            re.match(r"(`{3,}|~{3,})", candidate)
            if indent <= 3
            else None
        )
        if fence_match is not None:
            marker = fence_match.group(1)
            if fence is None:
                fence = (marker[0], len(marker))
            elif marker[0] == fence[0] and len(marker) >= fence[1]:
                fence = None
            continue
        if fence is not None:
            continue
        heading = re.match(r"^(#{1,6})[ \t]+", line)
        if heading is not None:
            levels.append(len(heading.group(1)))
    return levels


def _between(document: str, start: str, end: str) -> str:
    assert start in document
    section = document.split(start, maxsplit=1)[1]
    assert end in section
    return section.split(end, maxsplit=1)[0]


def _window(document: str, marker: str, radius: int = 350) -> str:
    position = document.find(marker)
    assert position >= 0, marker
    return document[max(0, position - radius) : position + len(marker) + radius]


def _from_marker(document: str, marker: str) -> str:
    position = document.rfind(marker)
    assert position >= 0, marker
    return document[position:]


def _historical_before_current(document: str, marker: str) -> str:
    """Bound a historical append-only assertion before the current supersession."""

    position = document.rfind(marker)
    assert position >= 0, marker
    section = document[position:]
    current_marker = "2026-07-28 20:45 KST"
    assert current_marker in section
    return section.split(current_marker, maxsplit=1)[0]


def _display_int(value: int) -> str:
    return f"{value:,}"


def _display_ms(value: float) -> str:
    return f"{value:,.3f}"


def _canonical_json_sha256(value: object) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def test_en_ko_guides_match_parser_dependency_and_config_contracts() -> None:
    guides = (_read("docs/USER_GUIDE.md"), _read("docs/USER_GUIDE.ko.md"))
    for guide in guides:
        lowered = guide.casefold()
        for required in (
            "tree-sitter",
            "tree-sitter-javascript",
            "tree-sitter-typescript",
            "language_hint",
            "acorn",
            "esprima",
            "httpcore",
            "cryptography",
            "pyyaml",
            "build_call_graph",
            "analysis_worker_timeout",
            "applied_cross_hardware",
        ):
            assert required.casefold() in lowered, (required, guide[:80])
    forbidden = (
        "uses `esprima` by default",
        "기본 파서는 `esprima`",
        "no pyyaml needed",
        "pyyaml 불필요",
        "optional `cryptography`",
        "선택 패키지 `cryptography`",
        "not_applicable_cross_hardware",
    )
    combined = "\n".join(guides).casefold()
    assert not [phrase for phrase in forbidden if phrase.casefold() in combined]


def test_readme_alias_and_en_ko_docs_pin_the_mcp_contract() -> None:
    assert _read_bytes("README.md") == _read_bytes("README.en.md")

    english_readme = _squash(_read("README.en.md"))
    korean_readme = _squash(_read("README.ko.md"))
    for readme in (english_readme, korean_readme):
        for required in (
            "Python 3.10-3.13",
            "~/.bundleInspector/cache",
            "bundleinspector://jobs/{job_id}",
            "application/json",
            "opaque",
            *MCP_TOOLS,
            *MCP_PAGE_KINDS,
        ):
            assert required in readme
        assert "Python 3.10+" not in readme
    assert "three read-only tools" in english_readme
    assert "읽기 전용 도구" in korean_readme and "세 개" in korean_readme

    guide_specs = (
        (
            _read("docs/USER_GUIDE.md"),
            "## MCP Server",
            "## 🧭 CLI Reference",
            "exact same root",
            "no supported adoption command",
            "Transport is `stdio` only",
        ),
        (
            _read("docs/USER_GUIDE.ko.md"),
            "## MCP 서버",
            "## 🧭 CLI 레퍼런스",
            "정확히 같은 root",
            "지원되는 adoption command도 없습니다",
            "transport는 `stdio`만 지원",
        ),
    )
    for guide, start, end, cache_contract, owner_contract, transport_contract in guide_specs:
        section = _between(guide, start, end)
        normalized = _squash(section)
        folded = normalized.casefold()
        for required in (
            "~/.bundleInspector/cache",
            ".public-view-key",
            "built-in `local` principal",
            cache_contract,
            owner_contract,
            transport_contract,
        ):
            assert required.casefold() in folded

        documented_tools = set(
            re.findall(r"(?m)^\| `([a-z_]+)(?:\([^`]*\))?` \|", section)
        )
        assert documented_tools == MCP_TOOLS
        page_row = next(line for line in section.splitlines() if "`get_report_page(" in line)
        assert set(re.findall(r"`([a-z]+)`", page_row)) == MCP_PAGE_KINDS


def test_privileged_mcp_dashboard_and_storage_docs_match_current_contract() -> None:
    english_readme = _read("README.en.md")
    korean_readme = _read("README.ko.md")
    english_guide = _read("docs/USER_GUIDE.md")
    korean_guide = _read("docs/USER_GUIDE.ko.md")
    config_reference = _read("docs/CONFIG_REFERENCE.md")
    checklist = _read("docs/IMPLEMENTATION_CHECKLIST.md")

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for document in (english_readme, korean_readme, english_guide, korean_guide):
        for required in (
            "bundleInspector-mcp-privileged",
            "mcp-ai-1",
            "mcp-ai-error-1",
            "mcp-ai-analysis-7",
            "analysis-v7",
            "passive-privileged.v7",
            "EvidenceRef",
            "parser backend",
            "correlation",
            "provenance",
            "tags_total",
            "tags_truncated",
            "collaboration-v2",
            "Burp MCP",
            "caller_asserted_unverified",
            "comparison_unavailable",
            "96 KiB",
            "64 KiB",
            "rule_identities_total",
            "rule_identities_truncated",
            "BISA4",
            "BISA3",
            "asset_ref=null",
        ):
            assert required in document, (required, document[:80])
        assert "durable outbox" in _squash(document).casefold()
        assert "REQUEST_CONTRACT_SOURCE_LIMIT" in document
        assert "REQUEST_CONTRACT_NAME_LIMIT" in document
        assert "REQUEST_CONTRACT_NOTE_LIMIT" in document
        assert "REQUEST_CONTRACT_SOURCE_EXTENT_NOT_COMPUTED" in document

    privileged_specs = "\n".join((english_guide, config_reference, checklist))
    for tool_name in PRIVILEGED_PASSIVE_TOOLS | PRIVILEGED_COLLABORATION_TOOLS:
        assert f"`{tool_name}`" in privileged_specs
    normalized_config_reference = _squash(config_reference)
    for required in (
        "exact totals",
        "signed cursor",
        "truncated source slice",
        "no continuation cursor",
        "body.fields_truncated",
        "names_truncated",
        "HTTP(S)-only",
        "`unavailable`",
        "direct DTO",
        "no LLM",
        "re-scan",
        "mcp-ai-analysis-7",
        "passive-privileged.v7",
        "EvidenceRef",
        "rule_identities_total",
        "rule_identities_truncated",
        "BISA4",
        "BISA3",
        "asset_ref=null",
        "durable outbox",
    ):
        assert required.casefold() in privileged_specs.casefold(), required

    byte_aware_tools = {
        "query_findings",
        "get_completeness",
        "get_provenance",
        "get_correlation_neighborhood",
        "get_request_contract",
        "get_collaboration_manifest",
        "query_validation_evidence",
        "get_feedback_overlay",
    }
    for document in (english_readme, korean_readme, english_guide, korean_guide):
        for tool_name in byte_aware_tools:
            assert f"`{tool_name}`" in document
        assert "locked journal" in _squash(document).casefold()
        assert "BUDGET_EXCEEDED" in document
        assert "cited_evidence_refs" in document
    assert "terminal and count-filled pages may be smaller" in english_readme.casefold()
    assert "terminal and count-filled pages may be smaller" in english_guide.casefold()
    assert "Terminal page와 count를 채운 page는 더 작을 수 있습니다" in korean_readme
    assert "Terminal page와 count를 채운 page는 더 작을 수 있습니다" in korean_guide

    assert "자동 기동되지" in korean_guide
    assert "autonomous tool loop" in korean_guide
    assert "configured output thresholds may omit rows" in english_readme.casefold()
    assert "설정된 output threshold는 rendered" in korean_readme
    assert "canonical scanner/persisted finding set" in english_guide
    assert "canonical scanner/persisted finding set" in korean_guide

    for required in (
        "### Storage Key Domains, Encryption, and Redaction",
        ".checkpoint-key",
        ".artifact-key",
        ".report-head-key",
        ".public-view-key",
        "--config-key",
        "BICP1",
        "BIC1",
        "Legacy plaintext checkpoints are rejected",
        "legacy plaintext entries",
        "does not sanitize output",
        "never copy one domain's key into another",
    ):
        assert required in normalized_config_reference, required

    assert _markdown_heading_levels(english_guide) == _markdown_heading_levels(
        korean_guide
    )


def test_docs_pin_checkpoint_body_aggregate_and_persistence_contracts() -> None:
    english_readme = _read("README.en.md")
    korean_readme = _read("README.ko.md")
    english_guide = _read("docs/USER_GUIDE.md")
    korean_guide = _read("docs/USER_GUIDE.ko.md")
    config_reference = _read("docs/CONFIG_REFERENCE.md")
    checklist = _read("docs/IMPLEMENTATION_CHECKLIST.md")
    primary_docs = (
        english_readme,
        korean_readme,
        english_guide,
        korean_guide,
    )

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    assert _markdown_heading_levels(
        "# visible\n```sh\n# fenced comment\n```\n## visible"
    ) == [1, 2]
    assert _markdown_heading_levels(english_readme) == _markdown_heading_levels(
        korean_readme
    )
    assert _markdown_heading_levels(english_guide) == _markdown_heading_levels(
        korean_guide
    )

    for document in primary_docs:
        normalized = _squash(document)
        for marker in (
            "`1, 2, 4, ...`",
            "`O(N log N)`",
            "`JSReferenceBodyRef v1`",
            "`body_ref`",
            "`captured_content`",
            "`inline_content`",
            "67,108,864",
            "4,096",
            "4,097",
            "`report_persistence_failed`",
            "presentation-only",
            "`PERF-003: NOT_MET`",
            "`NOT_ASSESSED`",
        ):
            assert marker in normalized, marker

        schema_window = _squash(
            _window(document, "`JSReferenceBodyRef v1`", radius=1_200)
        )
        for marker in (
            "checkpoint schema v1",
            "checkpoint schema v2",
            "`captured_content`",
            "`inline_content`",
            "`body_ref`",
            "body plaintext",
            "checkpoint envelope",
            "persisted report",
        ):
            assert marker.casefold() in schema_window.casefold(), marker

        authority_window = _squash(_window(document, "4,097", radius=800))
        for marker in (
            "source-disclosure authority",
            "finding/report/dashboard/MCP cap",
            "envelope",
        ):
            assert marker.casefold() in authority_window.casefold(), marker

        failure_window = _squash(
            _window(document, "`report_persistence_failed`", radius=900)
        )
        for marker in (
            "presentation-only",
            "dashboard/MCP join",
            "prior",
            "HEAD",
        ):
            assert marker.casefold() in failure_window.casefold(), marker

    english_contract = _squash(f"{english_readme}\n{english_guide}")
    for marker in (
        "ordinary terminal residual snapshot",
        "acknowledged only after the awaited durable write succeeds",
        "hard process death does not force a checkpoint flush",
        "only an `O(N log N)` serialization-work upper bound",
        "not a speedup, an `O(N)` guarantee, or an unlimited-scale claim",
    ):
        assert marker in english_contract, marker

    korean_contract = _squash(f"{korean_readme}\n{korean_guide}")
    for marker in (
        "ordinary terminal residual snapshot",
        "await한 durable write가 성공한 뒤에만 acknowledge",
        "hard process death에서는 checkpoint flush를 강제하지",
        "`O(N log N)` serialization-work 상한",
        "speedup, `O(N)` 보장, unlimited-scale",
    ):
        assert marker in korean_contract, marker

    normative_docs = (config_reference, checklist)
    for document in normative_docs:
        normalized = _squash(document)
        for marker in (
            "checkpoint schema v2",
            "`JSReferenceBodyRef v1`",
            "67,108,864",
            "4,097",
            "`report_persistence_failed`",
            "no sharding",
        ):
            assert marker.casefold() in normalized.casefold(), marker

    assert "`0 <= max_file_size <= 67,108,864`" in config_reference
    combined = "\n".join((*primary_docs, *normative_docs))
    assert "per-work-item checkpoints" not in combined.casefold()


def test_docs_pin_artifact_metadata_storage_boundary() -> None:
    documents = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
        "docs/CONFIG_REFERENCE.md": _read("docs/CONFIG_REFERENCE.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read(
            "docs/IMPLEMENTATION_CHECKLIST.md"
        ),
    }

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for path, document in documents.items():
        normalized = _squash(document)
        for marker in (
            "`BIC1`",
            "JS/AST/source-map",
            "`redact_tree`",
            "sanitized plaintext JSON",
            "generation lease",
            "8 MiB",
            "symmetric read/write admission",
            "exact limit is accepted",
            "`+1`",
            "before any target write",
            "model validation",
            "migration/preflight",
        ):
            assert marker.casefold() in normalized.casefold(), (path, marker)
        assert (
            "metadata is not `BIC1`-encrypted or authenticated"
            .casefold()
            in normalized.casefold()
        ), path

    combined = _squash("\n".join(documents.values())).casefold()
    for stale_claim in (
        "`bic1` js, ast, source-map, and metadata cache entries",
        "`bic1`-encrypted metadata",
        "`bic1` encrypted metadata",
        "does not mirror that 8 mib",
        "self-written metadata entry is rejected",
        "같은 8 mib admission이 없어",
    ):
        assert stale_claim not in combined


def test_docs_pin_artifact_recovery_lease_and_performance_boundary() -> None:
    documents = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
        "docs/CONFIG_REFERENCE.md": _read("docs/CONFIG_REFERENCE.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read(
            "docs/IMPLEMENTATION_CHECKLIST.md"
        ),
    }

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for path, document in documents.items():
        window = _squash(
            _window(document, "Artifact recovery and lease boundary", radius=6_000)
        )
        folded = window.casefold()
        for marker in (
            "JS/canonical-AST/source-map",
            "67,108,864-byte",
            "32-byte `BIC1` envelope overhead",
            "`ValueError`",
            "`ArtifactKeyUnavailableError`",
            "no key or payload mutation",
            "valid legacy plaintext",
            "invalid existing entries",
            "same-SHA",
            "`ArtifactPathAliasError`",
            "`RecursionError`",
            "`compare_digest`",
            "single `.artifact-key` generation lease",
            "real subprocess",
            "pre-set cancellation",
            "`AtomicRepairCancelledError`",
            "`ExistingArtifactReader`",
            "mutation-free",
            "outside the lease",
            "3,227,780-byte TypeScript",
            "68,141,120-byte canonical AST",
            "`ast_persistence_failed`",
            "`retryable=true`",
            "checkpoint `normalize`/partial",
            "`parse_complete_assets=0`",
            "`ast_hash=null`",
            "no AST target",
            "no `AtomicReadLimitError` or hard crash",
            "multi-SHA throughput may be lower",
            "no throughput or p95 benchmark",
            "OS file-lock",
            "full-directory portable-alias scan",
            "cleanup duration",
            "no fixed work/time bound",
            "peak allocation",
            "hostile namespace replacement",
        ):
            assert marker.casefold() in folded, (path, marker)


def test_docs_publish_step45_detector_closure_and_residuals() -> None:
    documents = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
        "docs/CONFIG_REFERENCE.md": _read("docs/CONFIG_REFERENCE.md"),
        "docs/HELDOUT_GOVERNANCE.md": _read("docs/HELDOUT_GOVERNANCE.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read(
            "docs/IMPLEMENTATION_CHECKLIST.md"
        ),
    }

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for path, document in documents.items():
        assert "Step-45" in document, path
        folded = _squash(document).casefold()
        for marker in (
            "direct/member/constant-alias `atob`",
            "provider credential",
            "HTTP endpoint",
            "computed",
            "`static-transform-atob`",
            "`encoded-source`",
            "decoded plaintext",
            "reconstruction",
            "`location`",
            "abstain",
            "25",
            "flag",
            "secret-category",
            "duplicat",
            "`client_route`",
            "`route_path`",
            "`chunk_route`",
            "`nextjs_page`",
            "unused",
            "enum",
            "catalog",
            "not_assessed",
            "`ws_message`",
            "`websocket_url`",
            "runtime",
            "cap",
        ):
            assert marker.casefold() in folded, (path, marker)
        assert "dynamic" in folded or "동적" in folded, path
        assert "universal" in folded or "보편" in folded, path
        assert (
            "not_assessed" in folded
            and ("reachability" in folded or "도달" in folded)
        ), path

    config_reference = documents["docs/CONFIG_REFERENCE.md"]
    for marker in (
        "RouteInventorySummary",
        "`path`, `kind`, and `execution_state`",
        "`framework_declaration`",
        "`static_catalog`",
        "`static_enum`",
        "`next_file`",
        "`route_pattern`",
        "`chunk_inference`",
        "`route_ast_node_budget_exhausted`",
        "`route_catalog_depth_exhausted`",
        "`route_catalog_item_budget_exhausted`",
        "`route_collection_depth_exhausted`",
        "`route_finding_budget_exhausted`",
        "`route_static_resolution_budget_exhausted`",
        "`route_static_resolution_depth_exhausted`",
        "`route_static_value_length_exhausted`",
    ):
        assert marker in config_reference, marker


def test_docs_scope_operational_unadjudicated_findings() -> None:
    english_docs = (
        _read("README.en.md"),
        _read("docs/USER_GUIDE.md"),
        _read("docs/CONFIG_REFERENCE.md"),
        _read("docs/HELDOUT_GOVERNANCE.md"),
        _read("docs/IMPLEMENTATION_CHECKLIST.md"),
    )
    korean_docs = (
        _read("README.ko.md"),
        _read("docs/USER_GUIDE.ko.md"),
    )

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for document in (*english_docs, *korean_docs):
        normalized = _squash(document)
        folded = normalized.casefold()
        for marker in (
            "2,765",
            "383 unadjudicated",
            "3,148",
            "1,228 / 780 / 537 / 603",
            "16",
            "190.38",
            "e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717",
            "FP/FN denominator",
        ):
            assert marker.casefold() in folded, marker
        assert "precision" in folded and "recall" in folded
        assert "universal" in folded or "보편" in folded


def test_operational_certificate_does_not_claim_projector_e2e() -> None:
    english_docs = {
        "README.en.md": _read("README.en.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/CONFIG_REFERENCE.md": _read("docs/CONFIG_REFERENCE.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read("docs/IMPLEMENTATION_CHECKLIST.md"),
        "docs/HELDOUT_GOVERNANCE.md": _read("docs/HELDOUT_GOVERNANCE.md"),
    }
    korean_docs = {
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
    }

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for path, document in {**english_docs, **korean_docs}.items():
        window = _squash(_window(document, "383 unadjudicated", radius=2_500))
        folded = window.casefold()
        assert "projection invariance" not in folded, path
        assert "projection parity" not in folded, path
        for marker in (
            "sanitized `Report` payload",
            "`dashboard_join_context` structure",
            "`PublicReportProjector`",
            "`PrivilegedAnalysisProjector`",
            "`DashboardReporter`",
            "separate synthetic/contract tests",
        ):
            assert marker.casefold() in folded, (path, marker)

    for path, document in english_docs.items():
        assert (
            "not a 53-case dashboard/MCP end-to-end certificate"
            in _squash(document)
        ), path
    for path, document in korean_docs.items():
        assert (
            "53-case dashboard/MCP end-to-end certificate가 아닙니다"
            in _squash(document)
        ), path
    _assert_docs_pin_current_local_verification_and_execution_scope()


def _assert_docs_pin_current_local_verification_and_execution_scope() -> None:
    operational_docs = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
        "docs/CONFIG_REFERENCE.md": _read("docs/CONFIG_REFERENCE.md"),
        "docs/HELDOUT_GOVERNANCE.md": _read("docs/HELDOUT_GOVERNANCE.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read(
            "docs/IMPLEMENTATION_CHECKLIST.md"
        ),
    }
    for path, document in operational_docs.items():
        folded = _squash(document).casefold()
        for marker in (
            "`no_cover`",
            "`use_headless=false`",
        ):
            assert marker.casefold() in folded, (path, marker)
        assert "not an always-on ci" not in folded, path
        assert "not always-on ci" not in folded, path
        if path.endswith(".ko.md"):
            for marker in (
                "항상 선택",
                "coverage tracing만 일시 중지",
                "skip하지",
            ):
                assert marker in folded, (path, marker)
        else:
            for marker in (
                "always selected",
                "pauses coverage tracing",
                "does not skip",
            ):
                assert marker in folded, (path, marker)

    snapshot_docs = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read(
            "docs/IMPLEMENTATION_CHECKLIST.md"
        ),
    }
    for path, document in snapshot_docs.items():
        folded = _squash(document).casefold()
        for marker in (
            "public-v4",
            "2,765",
            "383",
            "3,148",
            "190.38",
            "e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717",
            "19",
            "wheel",
            "github actions",
        ):
            assert marker.casefold() in folded, (path, marker)
        assert "linux" in folded, path
        assert "release gate" in folded, path

    semantic_docs = {
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
        "docs/IMPLEMENTATION_CHECKLIST.md": _read(
            "docs/IMPLEMENTATION_CHECKLIST.md"
        ),
    }
    for path, document in semantic_docs.items():
        folded = _squash(document).casefold()
        for marker in (
            "scanner evidence class",
            "not exploit proof",
            "direct/member/constant-alias `atob`",
            "`static-transform-atob`",
            "`encoded-source`",
            "`location`",
            "abstain",
        ):
            assert marker.casefold() in folded, (path, marker)

    english_guide = _squash(_read("docs/USER_GUIDE.md")).casefold()
    korean_guide = _squash(_read("docs/USER_GUIDE.ko.md")).casefold()
    checklist = _squash(_read("docs/IMPLEMENTATION_CHECKLIST.md")).casefold()
    assert "confirmed taint requires a real def-use chain" not in english_guide
    assert "confirmed taint는" not in korean_guide
    assert "실제 def-use chain이 있어야" not in korean_guide
    assert "while shadows, invalid order" not in checklist
    assert _read_bytes("README.md") == _read_bytes("README.en.md")


def test_docs_pin_authenticated_report_startup_cache_and_dashboard_contract() -> None:
    primary_docs = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
    }
    normative = _squash(
        "\n".join(
            (
                _read("docs/CONFIG_REFERENCE.md"),
                _read("docs/IMPLEMENTATION_CHECKLIST.md"),
            )
        )
    )

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    for path, document in primary_docs.items():
        normalized = _squash(document)
        for token in (
            "bundleinspector.privileged-startup/v2",
            "dashboard_analysis_ref",
            "expected_analysis_revision",
            ".report-head-key",
            "32",
            "100,000",
            "64 MiB",
            "runtime-observation-marker-v2",
            "collector_telemetry_invalid",
            "headless_runtime_observation_limit",
            "request_blocked",
            "11",
        ):
            assert token in normalized, (path, token)
        assert "startup payload schema v1 is unsupported; re-sign the profile using v2" in normalized
        assert "report_id: null" in normalized
        assert "sidecar-free legacy" in normalized.casefold() or "HEAD-less legacy" in normalized

    for token in (
        "Five stored top-level key domains",
        "payload, exact HEAD, then latest HEAD",
        "64 MiB pre-parse",
        "bundleinspector.privileged-startup/v2",
        "dashboard_analysis_ref",
        "expected_analysis_revision",
        "nonselectable",
        "same-ID semantic",
        "32 entries",
        "100,000 prepared rows",
        "authenticated HEAD",
        "cold restart",
        "runtime-observation-marker-v2",
        "response_absent",
        "handshake confirmed",
        "two JSON islands",
        "successful owned persistence",
        "presentation-only",
    ):
        assert token.casefold() in normative.casefold(), token

    assert '"schema_version": "bundleinspector.privileged-startup/v1"' not in "\n".join(
        primary_docs.values()
    )
    assert "`report_id` | Optional portable exact report identifier" in normative
    assert "latest-report compatibility mode" not in normative


def test_privileged_docs_pin_final_wire_budget_and_external_boundaries() -> None:
    primary_docs = {
        "README.en.md": _read("README.en.md"),
        "README.ko.md": _read("README.ko.md"),
        "docs/USER_GUIDE.md": _read("docs/USER_GUIDE.md"),
        "docs/USER_GUIDE.ko.md": _read("docs/USER_GUIDE.ko.md"),
    }
    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    assert len(PRIVILEGED_PASSIVE_TOOLS) == 12
    assert len(PRIVILEGED_COLLABORATION_TOOLS) == 6

    common_tokens = (
        "19",
        "mapping key",
        "notes_truncated=true",
        "INVALID_SPAN",
        "PER_CALL_LIMIT",
        "BUDGET_EXCEEDED",
        "max(0, min(64 KiB, N//10, N-1))",
        "max(0, min(256 KiB, N//5, N-1))",
        "drvfs",
        "abcD:/...",
        "/users/...",
        "Claude Desktop",
        "128 KiB",
        "256 KiB",
        "PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes",
        "262144",
    )
    for path, document in primary_docs.items():
        normalized = _squash(document)
        for token in common_tokens:
            assert token in normalized, (path, token)
        folded = normalized.casefold()
        assert "disabled" in folded and (
            "unimplemented" in folded or "구현되지 않았" in normalized
        )
        assert (
            "external certification" in folded
            or "external certification" in normalized
        )
        assert "convert" in folded and (
            "discards any supplied join context" in folded
            or "join context도 폐기" in normalized
        )
    assert "report size never auto-starts" in _squash(primary_docs["README.en.md"])
    assert "report 크기 때문에 어느 stdio server도 자동 기동되지" in _squash(
        primary_docs["README.ko.md"]
    )

    config_reference = _squash(_read("docs/CONFIG_REFERENCE.md"))
    checklist = _squash(_read("docs/IMPLEMENTATION_CHECKLIST.md"))
    normative = "\n".join((config_reference, checklist))
    for token in (
        "13 base",
        "19",
        "200",
        "50",
        "process-lifetime",
        "idempotency key",
        "get_source_slice.text",
        "CallToolResult",
        "PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes",
        "262144",
        "ReasonCode",
        "AnalysisStage",
        "CompletenessIssueCode",
        "CappedPassName",
        "NeighborhoodEdgeType",
        "ProvenanceKind",
    ):
        assert token in normative, token
    for edge_type in (
        "same_file",
        "import",
        "call_chain",
        "config",
        "env",
        "runtime",
        "taint",
    ):
        assert f"`{edge_type}`" in config_reference
    for reasoning in (
        "findings located in the same asset",
        "connected by an import relationship",
        "connected by a call chain",
        "share a configuration reference",
        "share an environment branch",
        "loaded in the same runtime context",
        "connected by a taint data-flow",
    ):
        assert reasoning in config_reference
    assert "report size never auto-starts" in config_reference
    assert "Malformed non-list `notes` are not traversed" in config_reference
    assert "cannot create unbounded work or revision churn" in config_reference
    assert "distinct accepted plus rejected anchors remain within 1-20" in config_reference
    assert "item count cannot exceed distinct accepted anchors" in config_reference
    assert "A2 active tier is disabled and unimplemented" in normative
    assert "`NOT_ASSESSED`" in normative


def test_mcp_chaining_normative_addenda_pin_current_claim_boundary() -> None:
    requirements = _squash(
        _read(
            "next_plan/mcp_ai_burp_chaining/"
            "09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md"
        )
    )
    architecture = _squash(
        _read(
            "next_plan/mcp_ai_burp_chaining/"
            "10_MCP_BURP_COLLABORATION_ARCHITECTURE.md"
        )
    )
    validation = _squash(
        _read(
            "next_plan/mcp_ai_burp_chaining/"
            "11_MCP_CHAINING_VALIDATION_MATRIX.md"
        )
    )

    for document in (requirements, architecture, validation):
        for token in (
            "2026-07-19",
            "2026-07-22",
            "19",
            "128 KiB",
            "256 KiB",
            "PRIVILEGED_EFFECTIVE_LIMITS.combined_read_payload_bytes",
            "262144",
            "max(0, min(64 KiB, N//10, N-1))",
            "max(0, min(256 KiB, N//5, N-1))",
            "NOT_ASSESSED",
            ".report-head-key",
            "100,000",
            "64 MiB",
        ):
            assert token in document
        folded = document.casefold()
        for token in (
            "mcp-ai-analysis-7",
            "passive-privileged.v7",
            "EvidenceRef",
            "96 KiB",
            "64 KiB",
            "rule_identities_total",
            "rule_identities_truncated",
            "BISA4",
            "BISA3",
            "asset_ref=null",
            "BUDGET_EXCEEDED",
            "durable outbox",
            "MCP-AI-041",
            "VAL-044",
            "VAL-072",
            "NOT_ASSESSED",
        ):
            assert token.casefold() in folded, token
        for tool_name in (
            "query_findings",
            "get_completeness",
            "get_provenance",
            "get_correlation_neighborhood",
            "get_request_contract",
            "get_collaboration_manifest",
            "query_validation_evidence",
            "get_feedback_overlay",
        ):
            assert f"`{tool_name}`" in document
    assert "`MCP-AI-013` shipped disclosure profile" in requirements
    assert "`VAL-037` current implementation projection" in validation
    assert "DISABLED_UNIMPLEMENTED" in validation
    assert "Claude Desktop" in architecture
    assert "actual served wire는 default formula만 허용" in validation.casefold()
    assert "runtime marker/evidence v2" in validation.casefold()
    assert "dual json-island content binding" in validation.casefold()
    assert "successful owned persistence" in validation.casefold()
    assert "not satisfied" in requirements.casefold()
    assert "PASS가 아니다" in architecture
    assert "PASS가 아니며" in validation


def test_current_source_docs_pin_remediation_authority_and_operational_scope() -> None:
    product_paths = (
        "README.md",
        "README.en.md",
        "README.ko.md",
        "docs/USER_GUIDE.md",
        "docs/USER_GUIDE.ko.md",
        "docs/CONFIG_REFERENCE.md",
        "docs/IMPLEMENTATION_CHECKLIST.md",
    )
    for path in product_paths:
        current = _squash(_read(path))
        folded = current.casefold()
        assert "OPEN (Critical/P0)".casefold() not in folded, path
        assert "UNFIXED".casefold() not in folded, path
        for marker in (
            "REMEDIATED",
            "percent-encoded partial-slice",
            "form-urlencoded plus full-slice",
            "VAL-039",
            "SourceRedactionAuthorityV2",
            "raw-free",
            "recipe",
            "protected interval",
            "generationless",
            "static_composed",
            "missing/`false`",
            "public-v4",
            "analysis-v7",
            "passive-privileged.v7",
            "I-JSON",
            "9,007,199,254,740,991",
            "structural header/query/body",
            "detected secret",
            "NFKD",
            "3,148",
            "use_headless=False",
            "file://",
            "32 MiB",
        ):
            assert marker.casefold() in folded, (path, marker)
        assert "sha-256" in folded and "raw" in folded, path

    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    custom_rules = _read("docs/CUSTOM_RULES.md")
    assert "SourceRedactionAuthorityV2" in custom_rules
    assert "ambiguous" in custom_rules and "custom" in custom_rules
    governance = _squash(_read("docs/HELDOUT_GOVERNANCE.md"))
    for marker in (
        "3,148",
        "use_headless=False",
        "always selected",
        "`no_cover`",
        "does not skip",
        "NOT_ASSESSED",
    ):
        assert marker in governance

    validation_path = (
        "next_plan/mcp_ai_burp_chaining/11_MCP_CHAINING_VALIDATION_MATRIX.md"
    )
    validation = _read(validation_path)
    current_validation = _from_marker(
        validation,
        "## 2026-07-29 Step 45 publication supersession",
    )
    for marker in (
        "public-v4",
        "schema_version: 4",
        "mcp-ai-analysis-7",
        "passive-privileged.v7",
        "client_route",
        "execution_state=not_assessed",
        "static-transform-atob",
        "3,148",
        "190.38",
        "NOT_ASSESSED",
    ):
        assert marker.casefold() in current_validation.casefold()

    # Historical normative requirements remain intact even though their current status changed.
    assert (
        "| `VAL-039` | Slice redaction and digest | Credential canaries spanning slice "
        "boundaries, encodings, comments, templates, query/body text, and error messages "
        "are redacted after projection;"
    ) in _squash(validation)
    requirements = _squash(
        _read(
            "next_plan/mcp_ai_burp_chaining/"
            "09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md"
        )
    )
    assert "`MCP-AI-042` | P0" in requirements
    assert "MUST never be returned in source slices" in requirements


def test_current_plan_supersessions_pin_v4_v7_detection_and_external_boundaries() -> None:
    marker = "## 2026-07-29 Step 45 publication supersession"
    mcp_paths = (
        "next_plan/mcp_ai_burp_chaining/README.md",
        "next_plan/mcp_ai_burp_chaining/00_IMPLEMENTATION_MASTER_PLAN.md",
        "next_plan/mcp_ai_burp_chaining/01_USER_OUTCOME_AND_ACCEPTANCE_CONTRACT.md",
        "next_plan/mcp_ai_burp_chaining/09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md",
        "next_plan/mcp_ai_burp_chaining/10_MCP_BURP_COLLABORATION_ARCHITECTURE.md",
        "next_plan/mcp_ai_burp_chaining/11_MCP_CHAINING_VALIDATION_MATRIX.md",
    )
    for path in mcp_paths:
        document = _read(path)
        assert document.count(marker) == 1, path
        current = _squash(_from_marker(document, marker)).casefold()
        for token in (
            "public-v4",
            "schema_version: 4",
            "mcp-ai-analysis-7",
            "passive-privileged.v7",
            "client_route",
            "route_path",
            "chunk_route",
            "nextjs_page",
            "execution_state=not_assessed",
            "ws_message",
            "websocket_url",
            "static-transform-atob",
            "encoded-source",
            "2,765",
            "383",
            "3,148",
            "1,228 / 780 / 537 / 603",
            "190.38",
            "e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717",
            "not_assessed",
        ):
            assert token in current, (path, token)
        assert "universal" in current, path

    # The final completion report is an intentionally retained pre-Step-45 snapshot.
    final = _squash(
        _from_marker(
            _read("next_plan/FINAL_COMPLETION_REPORT.md"),
            "## 24. 2026-07-28 20:45 KST current remediation later supersession",
        )
    ).casefold()
    for token in (
        "public-v3",
        "analysis-v6",
        "sourceredactionauthorityv2",
        "sha-256(raw)",
        "static_composed",
        "3,174",
        "no-auto",
        "perf-003: not_met",
        "not_assessed",
        "disabled_unimplemented",
        "task-wide publication",
    ):
        assert token in final, token


def test_dashboard_plan_current_addenda_pin_persistence_and_file_contract() -> None:
    marker = "## 2026-07-29 Step 45 publication supersession"
    documents = (
        "next_plan/report_dashboard/README.md",
        "next_plan/report_dashboard/00_MASTER_PLAN.md",
        "next_plan/report_dashboard/01_ARCHITECTURE_DECISION.md",
        "next_plan/report_dashboard/02_DATA_MODEL_AND_VIEWMODEL.md",
        "next_plan/report_dashboard/03_INFORMATION_ARCHITECTURE.md",
        "next_plan/report_dashboard/05_VISUALIZATION_SPECS.md",
        "next_plan/report_dashboard/06_CONTRACTS_AND_ZERO_REGRESSION.md",
        "next_plan/report_dashboard/07_ROADMAP_AND_VERIFICATION.md",
    )
    for path in documents:
        document = _read(path)
        assert document.count(marker) == 1, path
        folded = _squash(_from_marker(document, marker)).casefold()
        for token in (
            "public-v4",
            "schema_version: 4",
            "mcp-ai-analysis-7",
            "passive-privileged.v7",
            "client_route",
            "route_path",
            "chunk_route",
            "nextjs_page",
            "execution_state=not_assessed",
            "route catalogs",
            "wordlists",
            "finding_indexes",
            "ws_message",
            "websocket_url",
            "static-transform-atob",
            "2,765",
            "383",
            "3,148",
            "190.38",
            "e5ab51fde7dd9af2d4aadedd1a011829ec6a9ea4c3002b6dd7e1b12e06275717",
            "not_assessed",
        ):
            assert token.casefold() in folded, (path, token)
        assert "substring" in folded and "fallback" in folded, path


def test_current_product_docs_pin_public_v4_pagination_cache_and_smoke_scope() -> None:
    documents = {
        "README.md": "This transport has no protocol authentication",
        "README.en.md": "This transport has no protocol authentication",
        "README.ko.md": "이 transport에는 protocol 인증이 없으며",
        "docs/USER_GUIDE.md": "Successful public tools return direct DTO objects.",
        "docs/USER_GUIDE.ko.md": "Public tool은 direct DTO object를 반환하며",
        "docs/CONFIG_REFERENCE.md": "- The public surface contains `list_jobs`",
        "docs/IMPLEMENTATION_CHECKLIST.md": "## MCP Public Projection",
    }
    for path, marker in documents.items():
        current = _from_marker(_read(path), marker)
        folded = _squash(current).casefold()
        for token in (
            "public-v4",
            "schema_version: 4",
            'kind: "jobs"',
            'kind: "report"',
            "strict nominal integer",
            "pre-v4",
            "tags_total",
            "tags_truncated",
            "runtime",
            "correlation",
            "generic",
            "additionalproperties",
            "request-known",
            "repository",
            "aes-gcm",
            "hmac",
            "o(page size)",
            "off-page",
            "cursor-free",
            "plaintext raw",
            "generation token",
            "secret-pattern",
            "process rss",
            "pydantic",
            "cache + candidate",
            "19",
            "get_capabilities",
            "list_authorized_analyses",
            "get_analysis_manifest",
            "get_collaboration_manifest",
            "source-level",
            "4,096",
            "16 kib",
            "deduplicated",
            "min(max_items, 4,096)",
            "min(max_bytes, 16 kib)",
            "logical",
            "heap",
            "rss",
            "list_job_ids",
            "resource unavailable",
            "path detail",
            "process-local",
            "positive-only",
            "32 entr",
            "64 kib",
            "key+ciphertext",
            "hmac",
            "aes-gcm",
            "downstream authority",
            "singleflight",
            "unknown",
            "uncached",
            "o(returned page)",
            "materializes every visible status",
            "latest report",
        ):
            assert token in folded, (path, token)
        assert "normalized selected mask" in folded.replace("-", " "), path
        assert "combined" in folded and "job+report" in folded, path
        assert "full authorized" in folded.replace("-", " "), path
        assert "thrash" in folded or "working set" in folded, path
        assert (
            "1..100" in current
            or "1 through 100" in current
            or "1-100" in current
            or "1부터 100까지" in current
        )
        assert "before" in folded or "전에" in current

    checklist = _read("docs/IMPLEMENTATION_CHECKLIST.md")
    assert (
        "- [ ] Before release, a freshly built public-v4 wheel must repeat the "
        "Windows/Linux real-stdio checks;"
    ) in checklist
    assert _read_bytes("README.md") == _read_bytes("README.en.md")


def test_historical_plan_sections_pin_public_secret_work_caps() -> None:
    documents = {
        "next_plan/mcp_ai_burp_chaining/README.md": (
            "## 2026-07-22 16:13 KST - Public secret-work bound supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/00_IMPLEMENTATION_MASTER_PLAN.md": (
            "## 9. 2026-07-22 16:13 KST - Public secret-work bound supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/01_USER_OUTCOME_AND_ACCEPTANCE_CONTRACT.md": (
            "## 14. 2026-07-22 16:13 KST public secret-work bound 재보정"
        ),
        "next_plan/mcp_ai_burp_chaining/09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md": (
            "## 24. 2026-07-22 16:13 KST - Public secret-work bound supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/10_MCP_BURP_COLLABORATION_ARCHITECTURE.md": (
            "## 25. 2026-07-22 16:13 KST - Public secret-work bound architecture supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/11_MCP_CHAINING_VALIDATION_MATRIX.md": (
            "## 24. 2026-07-22 16:13 KST - Public secret-work bound validation supersession"
        ),
        "next_plan/report_dashboard/README.md": (
            "## 2026-07-22 16:13 KST - Public secret-work bound supersession"
        ),
        "next_plan/report_dashboard/00_MASTER_PLAN.md": (
            "## 10. 2026-07-22 16:13 KST - Public secret-work bound supersession"
        ),
        "next_plan/report_dashboard/01_ARCHITECTURE_DECISION.md": (
            "## 2026-07-22 16:13 KST - Public secret-work bound architecture supersession"
        ),
        "next_plan/report_dashboard/02_DATA_MODEL_AND_VIEWMODEL.md": (
            "## 11. 2026-07-22 16:13 KST - Public secret-work bound model supersession"
        ),
        "next_plan/report_dashboard/06_CONTRACTS_AND_ZERO_REGRESSION.md": (
            "## 2026-07-22 16:13 KST - Public secret-work bound contract supersession"
        ),
        "next_plan/report_dashboard/07_ROADMAP_AND_VERIFICATION.md": (
            "## 2026-07-22 16:13 KST - Public secret-work bound verification supersession"
        ),
        "next_plan/FINAL_COMPLETION_REPORT.md": (
            "## 21. 2026-07-22 16:13 KST public secret-work bound later supersession"
        ),
    }
    for path, marker in documents.items():
        current = _squash(_historical_before_current(_read(path), marker)).casefold()
        for token in (
            "4,096",
            "16 kib",
            "deduplicated",
            "min(max_items, 4,096)",
            "min(max_bytes, 16 kib)",
            "logical",
            "heap",
            "rss",
        ):
            assert token in current, (path, token)
        assert "normalized selected mask" in current.replace("-", " "), path


def test_historical_plan_sections_pin_public_resolution_and_error_boundary() -> None:
    documents = {
        "next_plan/mcp_ai_burp_chaining/README.md": (
            "## 2026-07-22 16:41 KST - Public resolution/error boundary supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/00_IMPLEMENTATION_MASTER_PLAN.md": (
            "## 10. 2026-07-22 16:41 KST - Public resolution/error boundary supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/01_USER_OUTCOME_AND_ACCEPTANCE_CONTRACT.md": (
            "## 15. 2026-07-22 16:41 KST public resolution/error boundary 재보정"
        ),
        "next_plan/mcp_ai_burp_chaining/09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md": (
            "## 25. 2026-07-22 16:41 KST - Public resolution/error boundary supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/10_MCP_BURP_COLLABORATION_ARCHITECTURE.md": (
            "## 26. 2026-07-22 16:41 KST - Public resolution/error architecture supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/11_MCP_CHAINING_VALIDATION_MATRIX.md": (
            "## 25. 2026-07-22 16:41 KST - Public resolution/error validation supersession"
        ),
        "next_plan/report_dashboard/README.md": (
            "## 2026-07-22 16:41 KST - Public resolution/error boundary supersession"
        ),
        "next_plan/report_dashboard/00_MASTER_PLAN.md": (
            "## 11. 2026-07-22 16:41 KST - Public resolution/error boundary supersession"
        ),
        "next_plan/report_dashboard/01_ARCHITECTURE_DECISION.md": (
            "## 2026-07-22 16:41 KST - Public resolution/error architecture supersession"
        ),
        "next_plan/report_dashboard/02_DATA_MODEL_AND_VIEWMODEL.md": (
            "## 12. 2026-07-22 16:41 KST - Public resolution/error model supersession"
        ),
        "next_plan/report_dashboard/06_CONTRACTS_AND_ZERO_REGRESSION.md": (
            "## 2026-07-22 16:41 KST - Public resolution/error contract supersession"
        ),
        "next_plan/report_dashboard/07_ROADMAP_AND_VERIFICATION.md": (
            "## 2026-07-22 16:41 KST - Public resolution/error verification supersession"
        ),
        "next_plan/FINAL_COMPLETION_REPORT.md": (
            "## 22. 2026-07-22 16:41 KST public resolution/error later supersession"
        ),
    }
    for path, marker in documents.items():
        current = _squash(_historical_before_current(_read(path), marker)).casefold()
        normalized = current.replace("-", " ")
        for token in (
            "list_job_ids",
            "resource unavailable",
            "process local",
            "positive only",
            "32 entr",
            "64 kib",
            "hmac",
            "aes gcm",
            "combined",
            "singleflight",
            "uncached",
            "unknown",
            "evicted",
            "restart",
            "capacity",
            "o(returned page)",
            "visible status",
            "latest report",
        ):
            assert token in normalized, (path, token)
        assert "reauthor" in current or "재인가" in current, path
        assert "generation/storage" in current and "downstream" in current, path
        assert "list_jobs" in current or "| list cost |" in current, path
        assert (
            "bounded per call" in normalized or "rebuild per call" in normalized
        ), path
        assert (
            "full scan" in normalized
            or "full authorized scan" in normalized
            or "miss scans" in normalized
        ), path
        assert (
            "repository/path" in current
            or "repository exception" in current
            or "no exception/path" in current
            or "path-free" in current
            or "expose only" in current
        ), path


def test_historical_mcp_sections_pin_public_v2_cache_contract() -> None:
    documents = {
        "next_plan/mcp_ai_burp_chaining/README.md": (
            "## 2026-07-22 15:58 KST - Public-v2 pagination/cache boundary supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/00_IMPLEMENTATION_MASTER_PLAN.md": (
            "## 8. 2026-07-22 15:58 KST - Public-v2 pagination/cache boundary supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/01_USER_OUTCOME_AND_ACCEPTANCE_CONTRACT.md": (
            "## 13. 2026-07-22 15:58 KST public-v2 pagination/cache 인수 계약 재보정"
        ),
        "next_plan/mcp_ai_burp_chaining/09_MCP_AI_DYNAMIC_ANALYSIS_REQUIREMENTS.md": (
            "## 23. 2026-07-22 15:58 KST - Public-v2 pagination and cache-material supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/10_MCP_BURP_COLLABORATION_ARCHITECTURE.md": (
            "## 24. 2026-07-22 15:58 KST - Public-v2 pagination/cache architecture supersession"
        ),
        "next_plan/mcp_ai_burp_chaining/11_MCP_CHAINING_VALIDATION_MATRIX.md": (
            "## 23. 2026-07-22 15:58 KST - Public-v2 pagination/cache validation supersession"
        ),
    }
    current_sections: list[str] = []
    for path, marker in documents.items():
        current = _historical_before_current(_read(path), marker)
        current_sections.append(current)
        folded = _squash(current).casefold()
        for token in (
            "schema_version: 2",
            "kind",
            "strict nominal integer",
            "request-known-invalid",
            "i/o",
            "pre-v2",
            "generic fastmcp",
            "immutable",
            "o(page size)",
            "off-page",
            "cursor-free",
            "aes-gcm",
            "hmac",
            "plaintext raw",
            "generation token",
            "rss",
            "pydantic",
            "19",
            "source",
            "unkeyed",
            "not_assessed",
            "durable",
        ):
            assert token in folded, (path, token)
        assert re.search(r"cache\s*\+\s*candidate", current, re.IGNORECASE)

    combined = "\n".join(current_sections)
    for tool_name in (
        "get_capabilities",
        "list_authorized_analyses",
        "get_analysis_manifest",
        "get_collaboration_manifest",
    ):
        assert tool_name in combined
    assert "coordinated replacement" in combined.casefold()
    assert "disabled/unimplemented" in combined.casefold()


def test_historical_dashboard_sections_pin_integrity_and_public_v2_contract() -> None:
    documents = {
        "next_plan/report_dashboard/README.md": (
            "## 2026-07-22 15:58 KST - Public-v2 pagination/cache later supersession"
        ),
        "next_plan/report_dashboard/00_MASTER_PLAN.md": (
            "## 9. 2026-07-22 15:58 KST - Public-v2 pagination/cache later supersession"
        ),
        "next_plan/report_dashboard/01_ARCHITECTURE_DECISION.md": (
            "## 2026-07-22 15:58 KST - Public-v2 pagination/cache architecture supersession"
        ),
        "next_plan/report_dashboard/02_DATA_MODEL_AND_VIEWMODEL.md": (
            "## 10. 2026-07-22 15:58 KST - Public-v2 pagination/cache model supersession"
        ),
        "next_plan/report_dashboard/06_CONTRACTS_AND_ZERO_REGRESSION.md": (
            "## 2026-07-22 15:58 KST - Public-v2 pagination/cache contract supersession"
        ),
        "next_plan/report_dashboard/07_ROADMAP_AND_VERIFICATION.md": (
            "## 2026-07-22 15:58 KST - Public-v2 pagination/cache verification supersession"
        ),
    }
    for path, marker in documents.items():
        current = _historical_before_current(_read(path), marker)
        folded = _squash(current).casefold()
        for token in (
            "schema_version: 2",
            "strict nominal integer",
            "request-known-invalid",
            "immutable",
            "o(page size)",
            "off-page",
            "cursor-free",
            "aes-gcm",
            "hmac",
            "plaintext raw",
            "generation token",
            "rss",
            "19",
            "source",
            "unkeyed",
            "not_assessed",
            "durable",
        ):
            assert token in folded, (path, token)
        assert re.search(r"cache\s*\+\s*candidate", current, re.IGNORECASE)
        assert "coordinated" in folded

    final = _historical_before_current(
        _read("next_plan/FINAL_COMPLETION_REPORT.md"),
        "## 20. 2026-07-22 15:58 KST public-v2 pagination/cache later supersession",
    )
    final_folded = final.casefold()
    for token in (
        "schema_version: 2",
        "o(page size)",
        "aes-gcm",
        "hmac",
        "process rss",
        "get_collaboration_manifest",
        "unkeyed consistency",
        "not_assessed",
        "durable outbox/shared-transaction",
        "fresh final-wheel",
    ):
        assert token in final_folded, token


def test_docs_reject_stale_mcp_parallel_and_browser_guard_guidance() -> None:
    paths = ["README.md", "README.en.md", "README.ko.md"]
    paths.extend(
        str(path.relative_to(REPO_ROOT)) for path in sorted((REPO_ROOT / "docs").glob("*.md"))
    )
    combined = "\n".join(_read(path) for path in paths)
    folded = combined.casefold()

    assert not re.search(
        r"(?im)^\s*bundleinspector-mcp --cache-dir \.bundleinspector\s*$",
        combined,
    )
    assert not re.search(
        r"(?i)bundleinspector_parallel=(?:auto|[2-9][0-9]*)\s+bundleinspector analyze",
        combined,
    )
    for forbidden in (
        "after the guard disarms",
        "guard is scoped to the exploration phase",
        "guard disarms after exploration",
        "가드 해제 후",
        "가드가 해제된 후",
        "탐색 단계에만 적용",
    ):
        assert forbidden.casefold() not in folded

    english_guide = _squash(_read("docs/USER_GUIDE.md"))
    korean_guide = _squash(_read("docs/USER_GUIDE.ko.md"))
    assert "Local `analyze` is currently serial and does not read this variable" in english_guide
    assert "guard remains armed for the rest of that page lifetime" in english_guide
    assert "workers are always blocked in the headless context" in english_guide
    assert "로컬 `analyze`는 현재 serial이며 이 변수를 읽지 않습니다" in korean_guide
    assert "page lifetime의 나머지 동안 유지됩니다" in korean_guide
    assert "service worker를 항상 차단합니다" in korean_guide
    assert "raw asset bytes require `include_raw_content`" not in english_guide
    assert "raw asset byte는 `include_raw_content`" not in korean_guide


def test_config_reference_covers_every_runtime_field_and_storage_contract() -> None:
    reference = _read("docs/CONFIG_REFERENCE.md")
    normalized_reference = _squash(reference)
    missing_fields = [
        f"{model.__name__}.{field_name}"
        for model in CONFIG_MODELS
        for field_name in model.model_fields
        if f"`{field_name}`" not in reference
    ]
    assert not missing_fields

    for required in (
        "Every config model rejects unknown fields",
        "PyYAML is the normal YAML backend",
        "All four IR extraction flags are active",
        "analysis_worker_timeout",
        "casefold()",
        "exactly 64 sibling",
        ".bundleinspector-lock-00",
        ".bundleinspector-lock-3f",
        "Legacy per-payload lock files are not removed automatically",
        "concurrently replace a writable ancestor",
        'python -m pip install -e ".[mcp]"',
        "Severity floor for gated positive network requests",
        "asset analysis-input bytes",
    ):
        assert required in normalized_reference
    assert "does not apply the same CR/LF/NUL validator to the cookie map" not in reference
    auth_section = _between(reference, "## Auth", "## Crawler")
    for required in ("cookie", "CR", "LF", "NUL"):
        assert required in auth_section
    example = _read("examples/yaml-configs/default.yml")
    assert "Unknown or legacy fields are rejected" in example
    assert "analysis_worker_timeout: 30.0" in example
    assert "build_call_graph: true" in example


def test_custom_rule_docs_disclose_limits_and_reserved_noop_fields() -> None:
    custom_rules = _read("docs/CUSTOM_RULES.md")
    folded = custom_rules.casefold()
    assert "256" in custom_rules and "character" in folded
    assert "50,000" in custom_rules
    assert "50 ms" in folded or "0.05 second" in folded
    for disclosure in ("analysis_incomplete", "custom_rule_analysis_incomplete", "`partial`"):
        assert disclosure in custom_rules

    for marker in ("matcher.language", "evidence.snippet_from"):
        context = _window(custom_rules, marker).casefold()
        assert "reserved" in context
        assert any(
            wording in context
            for wording in (
                "no-op",
                "no runtime effect",
                "not currently enforced",
                "does not currently change",
                "currently ignored",
            )
        )


def test_en_ko_guides_pin_completeness_and_committed_benchmarks() -> None:
    guides = (_read("docs/USER_GUIDE.md"), _read("docs/USER_GUIDE.ko.md"))
    correlator = json.loads(_read("benchmarks/baselines/correlator.json"))
    detection = json.loads(_read("benchmarks/baselines/detection.json"))

    expected_measurements: set[str] = set()
    for scenario in correlator["scenarios"]:
        timings = scenario["timings_ms"]
        expected_measurements.update(
            {
                _display_int(scenario["modules"]),
                _display_int(scenario["findings"]),
                _display_int(scenario["edges"]),
                _display_int(scenario["peak_rss_bytes"]),
                _display_ms(timings["p50"]),
                _display_ms(timings["p95"]),
                *(_display_ms(value) for value in timings["p95_bootstrap_95_ci"]),
            }
        )
    for scenario in detection["scenarios"].values():
        timings = scenario["timings_ms"]
        expected_measurements.update(
            {
                _display_int(scenario["source_bytes"]),
                _display_int(scenario["peak_rss_bytes"]),
                _display_ms(timings["p50"]),
                _display_ms(timings["p95"]),
                *(_display_ms(value) for value in timings["p95_bootstrap_95_ci"]),
            }
        )

    for guide in guides:
        for required in (
            "Report.completeness.status",
            "`complete`",
            "`partial`",
            "`failed`",
            "`cancelled`",
            "source-map",
            "custom-rule",
            "worker timeout",
            "p95 +20%",
            "RSS +25%",
            "applied_cross_hardware_attribution_unavailable",
            "WSL2",
            "CPython 3.13.7",
            "AMD Ryzen 9 9950X",
            "end-to-end",
            "SLA",
            "peak RSS",
            *expected_measurements,
        ):
            assert required in guide, required

    checklist = _read("docs/IMPLEMENTATION_CHECKLIST.md")
    for measurement in expected_measurements:
        assert measurement in checklist, measurement
    detector_scaling = detection["scenarios"]["detector_scaling"]
    assert detector_scaling["expected_output_sha256"] in checklist
    assert "1,281/2,561/5,121/10,241" in checklist
    assert "zero incomplete runs" in checklist

    english = _squash(guides[0])
    korean = _squash(guides[1])
    assert "clean zero-finding result" in english
    assert "2 warmups and 30 measured runs per scenario" in english
    assert "No methodologically comparable pre-change baseline exists" in english
    assert "do **not** establish a speedup percentage" in english
    assert "not unseen external independent samples" in english
    assert "clean한 0-finding 결과" in korean
    assert "warmup 2회와 measured run 30회" in korean
    assert "속도 개선률을 증명하지 않습니다" in korean
    assert "unseen external independent sample이 아닙니다" in korean


def test_detection_governance_docs_match_committed_artifacts() -> None:
    public = json.loads(_read("tests/corpus/baseline.json"))
    public_gates = json.loads(_read("tests/corpus/gates.json"))
    frozen = json.loads(_read("tests/heldout/source/corpus/baseline.json"))
    frozen_gates = json.loads(_read("tests/heldout/source/corpus/gates.json"))
    heldout_metadata = json.loads(_read("tests/heldout/source/heldout.json"))

    public_gate_keys = {gate["key"] for gate in public_gates["gates"]}
    frozen_gate_keys = {gate["key"] for gate in frozen_gates["gates"]}
    assert public_gate_keys == set(public["required_gate_keys"])
    assert frozen_gate_keys == set(frozen["required_gate_keys"])
    assert public_gate_keys == frozen_gate_keys
    assert public["label_count"] == public["prediction_count"]
    assert frozen["label_count"] == frozen["prediction_count"]
    assert heldout_metadata["public_case_count"] == public["case_count"]
    assert heldout_metadata["held_out_case_count"] == frozen["case_count"]
    assert heldout_metadata["baseline_sha256"] == hashlib.sha256(
        _read_bytes("tests/heldout/source/corpus/baseline.json")
    ).hexdigest()
    assert heldout_metadata["gates_sha256"] == _canonical_json_sha256(frozen_gates)

    archive_digest = hashlib.sha256(
        _read_bytes("tests/heldout/frozen-governance.zip")
    ).hexdigest()
    assert _read("tests/heldout/frozen-governance.sha256").split() == [
        archive_digest,
        "frozen-governance.zip",
    ]

    expected_config_gate_keys = {
        "config",
        "config/auth0_domain",
        "config/firebase_database_url",
        "config/firebase_storage_url",
        "config/google_oauth_client",
        "config/google_service_account",
        "config/newrelic_browser_key",
        "config/sentry_dsn",
        "config/ssh_public_key",
        "config/stripe_publishable_key",
        "config/twilio_account_sid",
        "config/twilio_api_key_sid",
    }
    assert {
        key
        for key in public_gate_keys
        if key == "config" or key.startswith("config/")
    } == expected_config_gate_keys

    gate_count = len(public_gate_keys)
    public_cases = _display_int(public["case_count"])
    public_labels = _display_int(public["label_count"])
    public_predictions = _display_int(public["prediction_count"])
    frozen_cases = _display_int(frozen["case_count"])
    frozen_labels = _display_int(frozen["label_count"])
    frozen_predictions = _display_int(frozen["prediction_count"])

    english_readme_summary = (
        f"Public corpus: {public_cases} cases / {public_labels} labels; visible frozen "
        f"governance: {frozen_cases} cases / {frozen_labels} labels; both pass all "
        f"{gate_count} release gates with no labeled FP/FN"
    )
    assert english_readme_summary in _read("README.en.md")
    assert english_readme_summary in _read("README.md")
    assert _read_bytes("README.md") == _read_bytes("README.en.md")
    korean_readme = _read("README.ko.md")
    assert (
        f"public corpus {public_cases} case / {public_labels} label, visible frozen "
        f"governance {frozen_cases} case / {frozen_labels} label이 모두 {gate_count}개 "
        "release gate를 통과했고"
    ) in korean_readme
    assert "committed denominator 안의 labeled FP/FN은 0" in korean_readme

    english_guide = _squash(_read("docs/USER_GUIDE.md"))
    korean_guide = _squash(_read("docs/USER_GUIDE.ko.md"))
    assert (
        f"passes all {gate_count} release gates over {public_cases} cases and "
        f"{public_labels} labels/predictions"
    ) in english_guide
    assert (
        f"same {gate_count}-key profile over {frozen_cases} cases and "
        f"{frozen_labels} labels/predictions"
    ) in english_guide
    assert (
        f"{public_cases} case와 {public_labels} label/prediction에서 {gate_count}개 "
        "release gate"
    ) in korean_guide
    assert (
        f"{frozen_cases} case와 {frozen_labels} label/prediction에서 같은 "
        f"{gate_count}-key profile"
    ) in korean_guide

    checklist = _read("docs/IMPLEMENTATION_CHECKLIST.md")
    assert (
        f"| Public metrics | {public_cases} cases, {public_labels} labels/predictions, "
        f"{gate_count} release keys | {gate_count}/{gate_count} PASS"
    ) in checklist
    assert (
        f"| Frozen governance | {frozen_cases} cases, {frozen_labels} labels/predictions, "
        f"{gate_count} release keys | {gate_count}/{gate_count} PASS"
    ) in checklist

    governance = _read("docs/HELDOUT_GOVERNANCE.md")
    assert (
        f"| Public training/calibration + validation | {public_cases} (40 + 13) | "
        f"{public_labels} / {public_predictions} | {gate_count} | "
        f"PASS, {gate_count}/{gate_count} |"
    ) in governance
    assert (
        f"| Frozen governance | {frozen_cases} | {frozen_labels} / {frozen_predictions} | "
        f"{gate_count} | PASS, {gate_count}/{gate_count} |"
    ) in governance
    for fingerprint in (
        public["corpus_fingerprint"],
        public["gate_profile_fingerprint"],
        frozen["corpus_fingerprint"],
        frozen["gate_profile_fingerprint"],
        archive_digest,
    ):
        assert fingerprint in governance
    assert (
        f"The baselines publish {len(public['metrics'])} metric rows but enforce "
        f"{gate_count} release gates."
    ) in governance
    assert len(public["metrics"]) == len(frozen["metrics"])

    def metric_counts(baseline: dict[str, object], key: str) -> str:
        metrics = baseline["metrics"]
        assert isinstance(metrics, dict)
        metric = metrics[key]
        assert isinstance(metric, dict)
        return " / ".join(str(metric[name]) for name in ("tp", "tn", "fp", "fn"))

    for key in sorted(expected_config_gate_keys):
        public_counts = metric_counts(public, key)
        frozen_counts = metric_counts(frozen, key)
        assert f"| `{key}` | {public_counts} | {frozen_counts} |" in governance


def test_frozen_governance_doc_discloses_limits_and_exact_trigger_semantics() -> None:
    frozen = json.loads(_read("tests/heldout/source/corpus/baseline.json"))
    governance = _squash(_read("docs/HELDOUT_GOVERNANCE.md"))
    for required in (
        "frozen and independently partitioned",
        "It is not secret, unseen",
        "not group-aware or vendor-family-aware",
        f"must not be presented as {frozen['case_count']} independent vendor samples",
        "There is no URL/digest secret override",
        "Pull request | Always | No",
        "Push to `main` | Always | No",
        "Push of a `v*` tag | Always | Yes | Pre-publication governance run",
        "Weekly schedule (`17 3 * * 1`) | Always | Yes",
        "`release: published` | Always | Yes | Post-publication recheck only",
        "Manual dispatch, input false | Always | No",
        "Manual dispatch, `run_heldout_governance=true` | Always | Yes",
        "Publish a release only after that tag run passes",
        "cannot retroactively serve as the publication blocker",
        "scripts/build_heldout_governance_corpus.py",
        "scripts/update_detection_baseline.py",
        "scripts/update_heldout_governance_artifact.py --replace",
        "CI never updates these files automatically",
    ):
        assert required in governance
    corpus_readme = _squash(_read("tests/corpus/README.md"))
    assert "HELDOUT_GOVERNANCE.md" in corpus_readme
    assert "must not be described as an unseen statistical test set" in corpus_readme
