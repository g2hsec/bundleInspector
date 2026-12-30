"""F02-5: module-export references linked across the chunks of one bundle family."""

from __future__ import annotations

import copy
import hashlib
import itertools
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.config import Config
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.correlator import module_export_linker
from bundleInspector.correlator.journal import transform_journal
from bundleInspector.correlator.module_export_linker import (
    BUDGET_REASON,
    COMPONENT,
    CONFLICT_REASON,
    LinkApplier,
    LinkFamily,
    ModuleExportSummaries,
    ResolvedReference,
    bundle_families,
    link_module_exports,
    parse_summary,
    plan_module_export_links,
)
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.module_exports import RESOLUTION_METADATA_KEY, SUMMARY_VERSION, Reference
from bundleInspector.storage.analysis_finding_journal import AnalysisFindingJournal, JournalFindings
from bundleInspector.storage.models import Finding, JSAsset

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"
_BASE = "https://cdn.example.com/static/js/"
_RESOLVED = "https://api.example.com/v1/lan001A05"


def _split_files() -> dict[str, str]:
    folder = FIXTURES / "user_snippet_a_split"
    return {
        _BASE + path.name: path.read_text(encoding="utf-8")
        for path in sorted(folder.glob("*.js"))
    }


def _analyzer() -> AssetAnalyzer:
    config = Config()
    engine = RuleEngine(config.rules)
    engine.register_defaults()
    return AssetAnalyzer(JSParser(tolerant=config.parser.tolerant), IRBuilder(), engine, DedupCache())


def _asset(url: str, source: str, initiator: str = "") -> JSAsset:
    content = source.encode("utf-8")
    return JSAsset(
        url=url,
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=True,
        initiator=initiator,
    )


class _Run:
    """Per-asset analysis of the files (in the given order); nothing linked yet."""

    def __init__(self, files: dict[str, str], *, initiators: dict[str, str] | None = None) -> None:
        analyzer = _analyzer()
        self.summaries = ModuleExportSummaries()
        self.findings: list[Finding] = []
        for url, source in files.items():
            analyzed = analyzer.analyze_asset_standalone(
                _asset(url, source, (initiators or {}).get(url, "")), None, None,
            )
            self.summaries.add(getattr(analyzed, "module_export_summary", None))
            self.findings.extend(analyzed)

    @property
    def endpoint(self) -> Finding:
        (endpoint,) = [finding for finding in self.findings if finding.value_type == "api_endpoint"]
        return endpoint


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(mode="json", exclude={"created_at", "id"})


def test_split_chunks_link_the_url_and_header_in_any_order() -> None:
    files = _split_files()
    outcomes = []
    for order in itertools.permutations(files):
        run = _Run({url: files[url] for url in order})
        before = run.endpoint
        assert before.extracted_value == "${...}/lan001A05"
        # neither the order of the summaries nor of the findings changes the outcome
        for findings in (run.findings, list(reversed(run.findings))):
            copies = [finding.model_copy(deep=True) for finding in findings]
            linked, events = link_module_exports(copies, list(reversed(list(run.summaries))))
            assert (linked, events) == (1, [])
            (endpoint,) = [finding for finding in copies if finding.value_type == "api_endpoint"]
            outcomes.append(_stable(endpoint))

    endpoint = outcomes[0]
    assert all(outcome == endpoint for outcome in outcomes)
    assert endpoint["extracted_value"] == _RESOLVED
    assert endpoint["title"] == f"API Endpoint: POST {_RESOLVED}"
    contract = endpoint["metadata"]["request_contract"]
    assert contract["url"] == _RESOLVED
    assert contract["headers"]["Group-Seq"] == "group-7"
    assert "path_params" not in endpoint["metadata"]
    assert "path_parameter" not in endpoint["tags"]
    resolution = endpoint["metadata"][RESOLUTION_METADATA_KEY]
    assert resolution["basis"] == "module_export"
    # where each value is defined; the value itself is only in the request text it now completes
    assert [
        (item["target"], item.get("header"), item["module_id"], item["path"], item["location"])
        for item in resolution["references"]
    ] == [
        ("url", None, "5678", ["Z", "API_BASE_URL"],
         {"asset_url": _BASE + "179.chunk.js", "line": 5, "column": 28}),
        ("header", "Group-Seq", "5678", ["Z", "GROUP_SEQ"],
         {"asset_url": _BASE + "179.chunk.js", "line": 5, "column": 69}),
    ]


def test_linking_again_changes_nothing() -> None:
    run = _Run(_split_files())

    assert link_module_exports(run.findings, run.summaries)[0] == 1
    linked_once = [_stable(finding) for finding in run.findings]

    assert link_module_exports(run.findings, run.summaries) == (0, [])
    assert [_stable(finding) for finding in run.findings] == linked_once


def test_chunks_of_another_bundle_are_not_linked() -> None:
    files = _split_files()
    provider, consumer = (FIXTURES / "user_snippet_a_split" / name for name in ("179.chunk.js", "412.chunk.js"))
    for provider_url, provider_source in (
        # the same chunk global on another origin
        ("https://other.example.net/static/js/179.chunk.js", provider.read_text(encoding="utf-8")),
        # another chunk global on the same origin
        (_BASE + "179.chunk.js", provider.read_text(encoding="utf-8").replace("webpackChunkapp", "webpackChunkadmin")),
    ):
        run = _Run({provider_url: provider_source, _BASE + "412.chunk.js": consumer.read_text(encoding="utf-8")})
        assert link_module_exports(run.findings, run.summaries) == (0, [])
        assert run.endpoint.extracted_value == "${...}/lan001A05"
    assert len(files) == 2


def test_chunks_loaded_by_the_same_runtime_asset_form_one_family() -> None:
    files = _split_files()
    runtime = _BASE + "runtime.js"
    provider = files[_BASE + "179.chunk.js"].replace("webpackChunkapp", "webpackChunkvendor")
    run = _Run(
        {_BASE + "179.chunk.js": provider, _BASE + "412.chunk.js": files[_BASE + "412.chunk.js"]},
        initiators={_BASE + "179.chunk.js": runtime, _BASE + "412.chunk.js": runtime},
    )

    # without the runtime among the analyzed assets the initiator is a page, not a family
    assert link_module_exports(copy.deepcopy(run.findings), run.summaries)[0] == 0
    assert len(bundle_families(run.summaries, [runtime, *files])) == 1
    assert link_module_exports(run.findings, run.summaries, asset_urls=[runtime, *files])[0] == 1
    assert run.endpoint.extracted_value == _RESOLVED


def test_conflicting_copies_leave_the_reference_unresolved_with_an_event() -> None:
    files = _split_files()
    files[_BASE + "180.chunk.js"] = files[_BASE + "179.chunk.js"].replace(
        "https://api.example.com/v1", "https://staging.example.com/v1"
    ).replace("[[179]", "[[180]")
    run = _Run(files)

    linked, events = link_module_exports(run.findings, run.summaries)

    assert linked == 0
    assert events == [{
        "component": COMPONENT, "reason": CONFLICT_REASON, "partial_results": True,
        "coverage_preserved": True, "affected_count": 2,
    }]
    assert run.endpoint.extracted_value == "${...}/lan001A05"
    assert RESOLUTION_METADATA_KEY not in run.endpoint.metadata


def test_identical_copies_of_a_module_are_not_a_conflict() -> None:
    files = _split_files()
    files[_BASE + "180.chunk.js"] = files[_BASE + "179.chunk.js"].replace("[[179]", "[[180]")
    run = _Run(files)

    assert link_module_exports(run.findings, run.summaries) == (1, [])
    assert run.endpoint.extracted_value == _RESOLVED


@pytest.mark.parametrize(
    ("setting", "cap", "affected"),
    [("MAX_FAMILY_MODULES", 0, 1), ("MAX_FAMILY_REFERENCES", 1, 2)],
    ids=["modules", "references"],
)
def test_family_budget_exhaustion_is_disclosed(
    monkeypatch: pytest.MonkeyPatch, setting: str, cap: int, affected: int,
) -> None:
    run = _Run(_split_files())
    monkeypatch.setattr(module_export_linker, setting, cap)

    linked, events = link_module_exports(run.findings, run.summaries)

    assert linked == 0
    assert events == [{
        "component": COMPONENT, "reason": BUDGET_REASON, "partial_results": True,
        "coverage_preserved": True, "affected_count": affected,
    }]
    assert run.endpoint.extracted_value == "${...}/lan001A05"


def test_summaries_survive_a_checkpoint_round_trip() -> None:
    run = _Run(_split_files())
    state = json.loads(json.dumps(run.summaries.to_state()))
    # deterministic order: by (content hash, URL)
    assert [(item["file_hash"], item["file_url"]) for item in state] == sorted(
        (item["file_hash"], item["file_url"]) for item in state
    )

    restored = ModuleExportSummaries()
    restored.restore(state)
    restored.restore(state)

    assert len(restored) == 2
    assert restored.to_state() == run.summaries.to_state()
    assert link_module_exports(run.findings, restored)[0] == 1
    assert run.endpoint.extracted_value == _RESOLVED


def test_malformed_summaries_are_rejected() -> None:
    run = _Run(_split_files())
    (consumer,) = [item for item in run.summaries.to_state() if "rewrites" in item]
    (provider,) = [item for item in run.summaries.to_state() if "modules" in item]

    def changed(summary: dict[str, Any], path: tuple[Any, ...], value: Any) -> dict[str, Any]:
        result = json.loads(json.dumps(summary))
        target = result
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = value
        return result

    malformed = [
        "not a summary",
        # Positions of version 1 are those of the beautified text.
        changed(consumer, ("version",), 1),
        changed(consumer, ("version",), SUMMARY_VERSION + 1),
        changed(consumer, ("file_hash",), ""),
        changed(consumer, ("rewrites", 0, "value"), "/elsewhere"),
        changed(consumer, ("rewrites", 0, "severity"), "urgent"),
        changed(consumer, ("rewrites", 0, "headers", 0, "value"), "group"),
        changed(provider, ("modules", 0, "exports", 0, "confidence"), "certain"),
        changed(provider, ("modules", 0, "exports", 0, "leaves", 0), ["API_BASE_URL"]),
        changed(provider, ("truncated",), "yes"),
    ]
    summaries = ModuleExportSummaries()
    for item in malformed:
        assert summaries.add(item) is False
        with pytest.raises(ValueError):
            parse_summary(item)
    summaries.restore({"not": "a list"})

    assert len(summaries) == 0
    assert summaries.rejected == len(malformed) + 1


def test_journal_generation_is_linked_and_its_source_is_unchanged(tmp_path: Path) -> None:
    run = _Run(_split_files())
    source = JournalFindings(
        AnalysisFindingJournal(tmp_path / "journal", job_id="ws7-link", cipher=AESGCM(b"m" * 32))
    )
    source.extend(run.findings)
    plan = plan_module_export_links(run.summaries)
    applier = LinkApplier(plan)

    derived = transform_journal(source, applier)

    assert applier.linked == 1
    assert [finding.extracted_value for finding in source if finding.value_type == "api_endpoint"] == [
        "${...}/lan001A05"
    ]
    assert [finding.extracted_value for finding in derived if finding.value_type == "api_endpoint"] == [
        _RESOLVED
    ]
    again = LinkApplier(plan)
    relinked = transform_journal(derived, again)
    assert again.linked == 0
    assert [_stable(finding) for finding in relinked] == [_stable(finding) for finding in derived]


class _MemberPathResolver:
    """A resolver for another reference kind (the WS3 extension point)."""

    kind = "member_path"

    def __init__(self) -> None:
        self.seen: list[tuple[str, tuple[str, ...]]] = []

    def resolve(self, family: LinkFamily, reference: Reference) -> ResolvedReference | None:
        self.seen.append((reference.module_id, reference.path))
        return ResolvedReference("https://member.example.com", "member_path", family.members[0].file_url, 1, 0, "medium")


def test_resolvers_are_pluggable_by_reference_kind() -> None:
    run = _Run(_split_files())
    state = run.summaries.to_state()
    for summary in state:
        for rewrite in summary.get("rewrites", []):
            rewrite["url"][0]["kind"] = "member_path"
    summaries = ModuleExportSummaries()
    summaries.restore(state)
    resolver = _MemberPathResolver()

    linked, events = link_module_exports(run.findings, summaries, resolvers=[resolver])

    assert (linked, events) == (1, [])
    assert resolver.seen == [("5678", ("Z", "API_BASE_URL"))]
    endpoint = run.endpoint
    assert endpoint.extracted_value == "https://member.example.com/lan001A05"
    references = endpoint.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert [(item["target"], item["basis"]) for item in references] == [
        ("url", "member_path"), ("header", "module_export"),
    ]
