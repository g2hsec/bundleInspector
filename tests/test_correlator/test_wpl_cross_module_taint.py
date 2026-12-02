"""WP-L TNT-08 (link part): DOM taint flows connected across ES modules.

Covers the acceptance pair, the negatives table of the remediation plan (same-named export in a
different module, wrong relative path, shadowed local name, clean overwrite before the sink),
strict specifier resolution, determinism under file-order inversion and resume/retry safety.
"""

from __future__ import annotations

import copy
import hashlib
import json
from typing import Any, NamedTuple

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.config import Config, RuleConfig
from bundleInspector.core.asset_analyzer import _FILE_METADATA_KEYS, AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.correlator import cross_module_taint
from bundleInspector.correlator.cross_module_taint import (
    SUMMARY_STATE_KEY,
    AnalyzedFile,
    CrossModuleSummaries,
    analyzed_files,
    link_cross_module_flows,
    new_cross_module_flows,
)
from bundleInspector.correlator.graph import Correlator
from bundleInspector.normalizer.line_mapping import LineMapper, LineMapping
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingJournal,
    JournalFindings,
)
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Finding,
    JSAsset,
)

_BASE = "https://app.example/assets/"
_ORIGIN = "export const selected = location.hash.slice(1);\n"
_VIEW = (
    'import { selected } from "./origin.js";\n'
    'document.getElementById("panel").innerHTML = selected;\n'
)
_PAIR = {_BASE + "origin.js": _ORIGIN, _BASE + "view.js": _VIEW}


def _analyzer(rules: RuleConfig | None = None) -> AssetAnalyzer:
    config = Config()
    engine = RuleEngine(rules or config.rules)
    engine.register_defaults()
    return AssetAnalyzer(JSParser(tolerant=config.parser.tolerant), IRBuilder(), engine, DedupCache())


def _asset(url: str, source: str, *aliases: str) -> JSAsset:
    content = source.encode("utf-8")
    return JSAsset(
        url=url,
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=True,
        provenance=[AssetProvenance(url=alias) for alias in (url, *aliases)] if aliases else [],
    )


class _Applied(NamedTuple):
    added: int
    events: list[dict[str, Any]]


def _apply(
    findings: list[Finding] | JournalFindings,
    summaries: CrossModuleSummaries,
    files: list[AnalyzedFile],
    *,
    min_confidence: str = "low",
) -> _Applied:
    """The link step of both pipelines: append the linked flows that are not present yet."""
    flows, events = new_cross_module_flows(
        findings, summaries, files, min_confidence=min_confidence
    )
    findings.extend(flows)
    return _Applied(len(flows), events)


class _Run:
    """Per-asset analysis of a set of files, then the cross-module link."""

    def __init__(
        self,
        files: dict[str, str],
        *,
        rules: RuleConfig | None = None,
        aliases: dict[str, tuple[str, ...]] | None = None,
        line_mapper: LineMapper | None = None,
        min_confidence: str = "low",
        link: bool = True,
    ) -> None:
        analyzer = _analyzer(rules)
        self.assets = [
            _asset(url, source, *(aliases or {}).get(url, ())) for url, source in files.items()
        ]
        self.summaries = CrossModuleSummaries()
        self.findings: list[Finding] = []
        for asset in self.assets:
            analyzed = analyzer.analyze_asset_standalone(asset, line_mapper, None)
            self.summaries.add(getattr(analyzed, "cross_module_summary", None))
            self.findings.extend(analyzed)
        self.files = analyzed_files(self.assets)
        self.outcome: _Applied | None = (
            _apply(self.findings, self.summaries, self.files, min_confidence=min_confidence)
            if link
            else None
        )

    @property
    def flows(self) -> list[Finding]:
        return [
            finding
            for finding in self.findings
            if finding.value_type == "taint_flow" and finding.metadata.get("cross_module") is True
        ]

    @property
    def events(self) -> list[dict[str, Any]]:
        assert self.outcome is not None
        return self.outcome.events


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(mode="json", exclude={"created_at"})


# ----------------------------------------------------------------- acceptance pair


def test_reference_pair_yields_exactly_one_cross_module_flow() -> None:
    run = _Run(_PAIR)

    assert run.outcome is not None and run.outcome.added == 1 and run.events == []
    (flow,) = run.flows
    origin, view = run.assets
    (indicator,) = [finding for finding in run.findings if finding.value_type == "dom_html_sink"]
    assert (flow.rule_id, flow.category, flow.value_type) == (
        "taint-flow-detector",
        Category.SINK,
        "taint_flow",
    )
    # evidence at the SINK, identical to the evidence of the sink indicator of that line
    assert flow.evidence == indicator.evidence
    assert (flow.evidence.file_url, flow.evidence.file_hash, flow.evidence.line) == (
        view.url,
        view.content_hash,
        2,
    )
    metadata = flow.metadata
    assert metadata["cross_module"] is True
    assert metadata["confirmed"] is True and metadata["evidence"] == "confirmed"
    assert metadata["proof_scope"] == "static_dataflow"
    assert metadata["security_impact"] == "unverified"
    assert flow.meaning.execution == "unverified"
    assert flow.meaning.kind == "data_flow"
    assert metadata["source_location"] == {
        "file_url": origin.url,
        "file_hash": origin.content_hash,
        "line": 1,
        "column": 24,
    }
    assert (metadata["source_line"], metadata["sink_line"]) == (1, 2)
    assert metadata["flow_locations"] == {
        "source": {
            "file_url": origin.url,
            "file_hash": origin.content_hash,
            "line": 1,
            "column": 24,
            "coordinate_space": "analyzed",
        },
        "sink": {
            "file_url": view.url,
            "file_hash": view.content_hash,
            "line": 2,
            "column": 0,
            "coordinate_space": "analyzed",
        },
    }
    assert metadata["module_link"] == {
        "specifier": "./origin.js",
        "imported": "selected",
        "local": "selected",
        "exported": "selected",
        "import_line": 1,
        "export_line": 1,
    }
    assert metadata["is_first_party"] is True
    assert (flow.severity.value, flow.confidence.value) == ("high", "medium")
    assert flow.title == "Taint flow: URL/location -> innerhtml="
    assert "in origin.js" in flow.description
    assert flow.tags == ["taint_flow", "dataflow_xss", "source:location", "cross_module"]


def test_linked_flow_carries_the_annotations_of_its_file() -> None:
    run = _Run(_PAIR)
    (flow,) = run.flows
    (indicator,) = [finding for finding in run.findings if finding.value_type == "dom_html_sink"]
    indicator_metadata = indicator.model_dump(mode="json")["metadata"]

    for key in (*_FILE_METADATA_KEYS, "enclosing_scope", "is_first_party"):
        assert flow.metadata[key] == indicator_metadata[key], key


def test_reference_pair_with_only_the_sink_category_enabled() -> None:
    run = _Run(_PAIR, rules=RuleConfig(enabled_categories=["sink"]))

    assert [(flow.evidence.line, flow.metadata["source_location"]["line"]) for flow in run.flows] == [
        (2, 1)
    ]


def test_no_flow_when_the_sink_category_is_disabled() -> None:
    run = _Run(_PAIR, rules=RuleConfig(enabled_categories=["endpoint", "secret"]))

    assert run.flows == [] and len(run.summaries) == 0 and run.events == []


def test_linked_flow_takes_part_in_correlation_like_other_findings() -> None:
    run = _Run(_PAIR)
    (flow,) = run.flows
    (indicator,) = [finding for finding in run.findings if finding.value_type == "dom_html_sink"]

    graph = Correlator().correlate(run.findings)

    assert {
        frozenset((edge.source_id, edge.target_id)): edge.edge_type.value for edge in graph.edges
    } == {frozenset((flow.id, indicator.id)): "same_file"}
    assert (flow.correlation_ids, indicator.correlation_ids) == ([indicator.id], [flow.id])


# ----------------------------------------------------------------- negatives


@pytest.mark.parametrize(
    "files",
    [
        # same-named export in a DIFFERENT module: the imported module's own export is clean
        {
            "origin.js": 'export const selected = "static";\n',
            "other.js": _ORIGIN,
            "view.js": _VIEW,
        },
        # wrong relative path: the module that exports the source is somewhere else
        {"lib/origin.js": _ORIGIN, "view.js": _VIEW},
        {"origin.js": _ORIGIN, "pages/view.js": _VIEW},
        {
            "origin.js": _ORIGIN,
            "view.js": _VIEW.replace("./origin.js", "./origins.js"),
        },
        # the same base name in another directory is not a match
        {"vendor/origin.js": _ORIGIN, "app/view.js": _VIEW, "app/unrelated.js": "export const x = 1;\n"},
        # shadowed local name
        {
            "origin.js": _ORIGIN,
            "view.js": 'import { selected } from "./origin.js";\n'
            "function render(selected) { document.body.innerHTML = selected; }\n"
            'render("fixed");\n',
        },
        # clean local overwrite before the sink
        {
            "origin.js": _ORIGIN,
            "view.js": 'import { selected } from "./origin.js";\n'
            "let value = selected;\n"
            'value = "safe";\n'
            "document.body.innerHTML = value;\n",
        },
        # sanitized on either side
        {
            "origin.js": _ORIGIN,
            "view.js": 'import { selected } from "./origin.js";\n'
            "document.body.innerHTML = encodeURIComponent(selected);\n",
        },
        {
            "origin.js": "export const selected = encodeURIComponent(location.hash);\n",
            "view.js": _VIEW,
        },
        # the exported value is clean when the module body has run
        {
            "origin.js": 'export let selected = location.hash;\nselected = "";\n',
            "view.js": _VIEW,
        },
        # another exported name
        {"origin.js": "export const chosen = location.hash;\n", "view.js": _VIEW},
        # out of scope: default, namespace and package imports
        {
            "origin.js": "const selected = location.hash;\nexport default selected;\n",
            "view.js": 'import selected from "./origin.js";\ndocument.body.innerHTML = selected;\n',
        },
        {
            "origin.js": _ORIGIN,
            "view.js": 'import * as origin from "./origin.js";\ndocument.body.innerHTML = origin.selected;\n',
        },
        {
            "origin.js": _ORIGIN,
            "view.js": 'import { selected } from "origin";\ndocument.body.innerHTML = selected;\n',
        },
        # the import never reaches a sink
        {
            "origin.js": _ORIGIN,
            "view.js": 'import { selected } from "./origin.js";\ndocument.body.textContent = selected;\n',
        },
        # the module imports itself
        {"origin.js": 'import { selected } from "./origin.js";\n' + _ORIGIN + "document.body.title = selected;\n"},
    ],
    ids=[
        "same-name-in-different-module",
        "exporter-in-subdirectory",
        "importer-in-subdirectory",
        "misspelled-specifier",
        "same-basename-elsewhere",
        "shadowed-local-name",
        "clean-overwrite-before-sink",
        "sanitized-by-importer",
        "sanitized-by-exporter",
        "export-cleared-by-module-body",
        "different-export-name",
        "default-import",
        "namespace-import",
        "package-import",
        "import-without-sink",
        "self-import",
    ],
)
def test_no_false_link(files: dict[str, str]) -> None:
    run = _Run({_BASE + name: source for name, source in files.items()})

    assert run.flows == []
    assert run.outcome is not None and run.outcome.added == 0
    assert run.events == []
    assert [finding for finding in run.findings if finding.metadata.get("cross_module")] == []


def test_no_link_across_origins_or_schemes() -> None:
    for exporter_url in (
        "https://cdn.example/assets/origin.js",
        "http://app.example/assets/origin.js",
        "https://app.example:8443/assets/origin.js",
    ):
        run = _Run({exporter_url: _ORIGIN, _BASE + "view.js": _VIEW})
        assert run.flows == [], exporter_url


# ----------------------------------------------------------------- resolution


@pytest.mark.parametrize(
    ("exporter", "importer", "specifier"),
    [
        ("https://a.example/js/origin.js", "https://a.example/js/view.js", "./origin.js"),
        ("https://a.example/js/origin.js", "https://a.example/js/pages/view.js", "../origin.js"),
        ("https://a.example/js/lib/origin.js", "https://a.example/js/view.js", "./lib/origin.js"),
        ("https://a.example/js/origin.js", "https://a.example/js/view.js?v=3#x", "./origin.js"),
        ("https://A.example/js/origin.js", "https://a.example/js/view.js", "./origin.js"),
        ("https://a.example/js/my%20origin.js", "https://a.example/js/view.js", "./my origin.js"),
        ("file:///C:/app/src/origin.js", "file:///C:/app/src/view.js", "./origin.js"),
        ("file:///srv/app/origin.js", "file:///srv/app/ui/view.js", "../origin.js"),
        ("src/origin.js", "src/view.js", "./origin.js"),
        # extension substitution: only when the exact path is not an analyzed file
        ("https://a.example/js/origin.js", "https://a.example/js/view.js", "./origin"),
        ("https://a.example/js/origin.mjs", "https://a.example/js/view.js", "./origin"),
        ("file:///app/src/origin.ts", "file:///app/src/view.ts", "./origin"),
        ("file:///app/src/origin.ts", "file:///app/src/view.ts", "./origin.js"),
        ("file:///app/src/origin.tsx", "file:///app/src/view.tsx", "./origin.jsx"),
        # directory index
        ("file:///app/src/origin/index.js", "file:///app/src/view.js", "./origin"),
        ("file:///app/src/origin/index.ts", "file:///app/src/view.ts", "./origin/"),
    ],
)
def test_relative_specifier_resolves_to_the_one_analyzed_file(
    exporter: str,
    importer: str,
    specifier: str,
) -> None:
    run = _Run({exporter: _ORIGIN, importer: _VIEW.replace("./origin.js", specifier)})

    (flow,) = run.flows
    assert flow.metadata["source_location"]["file_url"] == exporter
    assert flow.evidence.file_url == importer
    assert run.events == []


def test_exact_path_wins_over_extension_substitution() -> None:
    run = _Run(
        {
            "file:///app/origin.js": 'export const selected = "static";\n',
            "file:///app/origin.ts": _ORIGIN,
            "file:///app/view.js": _VIEW,
        }
    )

    assert run.flows == [] and run.events == []


@pytest.mark.parametrize(
    "files",
    [
        # two files answer the extensionless specifier
        {"file:///app/origin.js": _ORIGIN, "file:///app/origin.ts": _ORIGIN + "// ts\n"},
        # a file and a directory index are different ranks: the file wins, no ambiguity ...
    ],
)
def test_ambiguous_target_is_not_linked_and_is_disclosed(files: dict[str, str]) -> None:
    run = _Run({**files, "file:///app/view.js": _VIEW.replace("./origin.js", "./origin")})

    assert run.flows == []
    # the sink itself is still reported by its indicator: a note, not lost coverage
    assert run.events == [
        {
            "component": "cross_module_taint",
            "reason": "import_target_ambiguous",
            "partial_results": True,
            "affected_count": 1,
            "coverage_preserved": True,
        }
    ]


def test_file_wins_over_a_directory_index() -> None:
    run = _Run(
        {
            "file:///app/origin.js": _ORIGIN,
            "file:///app/origin/index.js": 'export const selected = "static";\n',
            "file:///app/view.js": _VIEW.replace("./origin.js", "./origin"),
        }
    )

    assert [flow.metadata["source_location"]["file_url"] for flow in run.flows] == [
        "file:///app/origin.js"
    ]


def test_one_url_with_two_contents_is_ambiguous() -> None:
    run = _Run(_PAIR, link=False)
    origin, _view = run.assets
    other_version = _asset(origin.url, 'export const selected = "static";\n')

    outcome = _apply(
        run.findings, run.summaries, analyzed_files([*run.assets, other_version])
    )

    assert outcome.added == 0
    assert [event["reason"] for event in outcome.events] == ["import_target_ambiguous"]


@pytest.mark.parametrize(
    "rival",
    [
        # neither file exports a source value under that name
        'export const selected = "static"; // ts\n',
        # a source value, but under another name
        "export const other = location.hash;\n",
    ],
)
def test_ambiguous_target_that_cannot_supply_the_value_is_silent(rival: str) -> None:
    run = _Run(
        {
            "file:///app/origin.js": 'export const selected = "static";\n',
            "file:///app/origin.ts": rival,
            # another module of the job exports a source value: irrelevant for this import
            "file:///app/lib/origin.js": _ORIGIN,
            "file:///app/view.js": _VIEW.replace("./origin.js", "./origin"),
        }
    )

    assert run.flows == [] and run.events == []


def test_ambiguous_target_that_passes_the_name_on_is_disclosed() -> None:
    run = _Run(
        {
            "file:///app/origin.js": 'export const selected = "static";\n',
            "file:///app/origin.ts": 'export * from "./lib/origin.js";\n',
            "file:///app/lib/origin.js": _ORIGIN,
            "file:///app/view.js": _VIEW.replace("./origin.js", "./origin"),
        }
    )

    assert run.flows == []
    assert [(event["reason"], event["affected_count"]) for event in run.events] == [
        ("import_target_ambiguous", 1)
    ]


def test_content_collected_at_several_urls_is_found_through_any_of_them() -> None:
    run = _Run(
        {"file:///b/origin.js": _ORIGIN, "file:///a/view.js": _VIEW},
        aliases={"file:///b/origin.js": ("file:///a/origin.js",)},
    )

    (flow,) = run.flows
    # the source is reported at the URL the content was analyzed under
    assert flow.metadata["source_location"]["file_url"] == "file:///b/origin.js"
    assert run.files[0] == AnalyzedFile(
        "file:///b/origin.js", run.assets[0].content_hash, ("file:///a/origin.js",)
    )


@pytest.mark.parametrize(
    "barrel",
    [
        'export { selected } from "./origin.js";\n',
        'export * from "./origin.js";\n',
        'import { selected } from "./origin.js";\nexport { selected };\n',
    ],
)
def test_re_export_is_not_followed_and_is_disclosed(barrel: str) -> None:
    run = _Run(
        {
            _BASE + "origin.js": _ORIGIN,
            _BASE + "index.js": barrel,
            _BASE + "view.js": _VIEW.replace("./origin.js", "./index.js"),
        }
    )

    assert run.flows == []
    assert run.events == [
        {
            "component": "cross_module_taint",
            "reason": "re_export_not_followed",
            "partial_results": True,
            "affected_count": 1,
            "coverage_preserved": True,
        }
    ]


def test_unfollowed_link_is_lost_coverage_when_nothing_reports_its_sink() -> None:
    run = _Run(
        {
            _BASE + "origin.js": _ORIGIN,
            _BASE + "index.js": 'export * from "./origin.js";\n',
            _BASE + "view.js": 'import { selected } from "./index.js";\n'
            "document.body.innerHTML = selected;\n"
            "document.body.outerHTML = selected;\n"
            "document.write(selected);\n",
        },
        link=False,
    )
    state = run.summaries.to_state()
    (view,) = [summary for summary in state if summary.get("import_sinks")]
    assert [sink["sink_surfaced"] for sink in view["import_sinks"]] == [True, True, True]
    # two of the three sinks have no indicator finding (their rule was switched off, say)
    view["import_sinks"][0]["sink_surfaced"] = False
    view["import_sinks"][2]["sink_surfaced"] = False
    summaries = CrossModuleSummaries()
    summaries.restore(state)

    flows, events = link_cross_module_flows(summaries, run.files)

    assert flows == []
    assert events == [
        {
            "component": "cross_module_taint",
            "reason": "re_export_not_followed",
            "partial_results": True,
            "affected_count": 1,
            "coverage_preserved": True,
        },
        {
            "component": "cross_module_taint",
            "reason": "re_export_not_followed",
            "partial_results": True,
            "affected_count": 2,
        },
    ]


def test_import_of_a_name_the_module_does_not_export_is_silent() -> None:
    run = _Run(
        {
            _BASE + "origin.js": "export const other = location.hash;\n",
            _BASE + "view.js": _VIEW,
        }
    )

    assert run.flows == [] and run.events == []


# ----------------------------------------------------------------- verdicts


def test_flow_through_a_listener_is_probable() -> None:
    run = _Run(
        {
            _BASE + "origin.js": _ORIGIN,
            _BASE + "view.js": 'import { selected } from "./origin.js";\n'
            'document.addEventListener("click", () => { document.body.innerHTML = selected; });\n',
        }
    )

    (flow,) = run.flows
    assert flow.metadata["confirmed"] is False
    assert flow.metadata["evidence"] == "probable"
    assert flow.description.startswith("PROBABLE dataflow:")


def test_import_cycle_makes_the_flow_probable_with_an_assumption() -> None:
    run = _Run(
        {
            _BASE + "origin.js": 'import { boot } from "./view.js";\n' + _ORIGIN + "boot();\n",
            _BASE + "view.js": _VIEW + "export function boot() {}\n",
        }
    )

    (flow,) = run.flows
    assert flow.metadata["confirmed"] is False
    assert flow.metadata["provenance_assumptions"] == ["module_evaluation_order"]
    assert "import cycle" in flow.description
    assert "provenance-assumed" in flow.tags


def test_one_flow_per_source_occurrence_and_sink_occurrence() -> None:
    run = _Run(
        {
            _BASE + "origin.js": "export const a = location.hash;\nexport const b = document.cookie;\n",
            _BASE + "view.js": 'import { a, b } from "./origin.js";\n'
            "document.body.innerHTML = a;\n"
            "document.body.outerHTML = b;\n"
            "document.write(a + b);\n",
        }
    )

    assert [
        (
            flow.evidence.line,
            flow.metadata["sink"],
            flow.metadata["source_kind"],
            flow.metadata["source_location"]["line"],
        )
        for flow in run.flows
    ] == [
        (2, "innerhtml=", "location", 1),
        (3, "outerhtml=", "cookie", 2),
        (4, "document.write()", "location", 1),
        (4, "document.write()", "cookie", 2),
    ]
    assert len({flow.id for flow in run.flows}) == 4


def test_kind_specific_rules_are_applied_when_the_modules_are_linked() -> None:
    run = _Run(
        {
            _BASE + "origin.js": "export const where = window.location;\n"
            "export const path = location.pathname;\n",
            _BASE + "view.js": 'import { where, path } from "./origin.js";\n'
            "document.body.innerHTML = where.hash;\n"
            "document.body.innerHTML = where.unknownMember;\n"
            "location.href = where.pathname;\n"
            "location.href = path;\n"
            "document.body.outerHTML = path;\n",
        }
    )

    assert [(flow.evidence.line, flow.metadata["sink"]) for flow in run.flows] == [
        (2, "innerhtml="),
        (6, "outerhtml="),
    ]


@pytest.mark.parametrize(
    ("min_confidence", "expected"),
    [("low", 1), ("medium", 1), ("high", 0), ("HIGH ", 0), ("not-a-level", 1)],
)
def test_confidence_threshold_applies_to_linked_flows(min_confidence: str, expected: int) -> None:
    run = _Run(_PAIR, min_confidence=min_confidence)

    assert len(run.flows) == expected


def test_mapped_positions_are_recorded_for_both_files() -> None:
    mapper = LineMapper()
    mapper.add_mapping(LineMapping(1, 500, 1, 0))
    mapper.add_mapping(LineMapping(1, 900, 2, 0))

    run = _Run(_PAIR, line_mapper=mapper)

    (flow,) = run.flows
    origin, view = run.assets
    source_original = {"file_url": origin.url, "line": 1, "column": mapper.get_original(1, 24)[1]}
    assert flow.metadata["flow_locations"]["source"]["original"] == source_original
    assert flow.metadata["source_location"] == {
        "file_url": origin.url,
        "file_hash": origin.content_hash,
        "line": 1,
        "column": 24,
        "original_file_url": origin.url,
        "original_line": 1,
        "original_column": source_original["column"],
    }
    assert flow.metadata["flow_locations"]["sink"]["original"] == {
        "file_url": view.url,
        "line": flow.evidence.original_line,
        "column": flow.evidence.original_column,
    }
    assert (flow.evidence.original_line, flow.evidence.original_column) == mapper.get_original(2, 0)


# ----------------------------------------------------------------- determinism / resume / retry


def test_file_order_inversion_gives_the_identical_result() -> None:
    files = {
        _BASE + "origin.js": "export const a = location.hash;\nexport const b = document.cookie;\n",
        _BASE + "second.js": "export const c = document.referrer;\n",
        _BASE + "view.js": 'import { a, b } from "./origin.js";\nimport { c } from "./second.js";\n'
        "document.body.innerHTML = a + c;\ndocument.write(b);\n",
        _BASE + "other.js": 'import { c } from "./second.js";\ndocument.body.outerHTML = c;\n',
    }

    forward = _Run(files)
    backward = _Run(dict(reversed(list(files.items()))))

    assert len(forward.flows) == 4
    assert [_stable(flow) for flow in forward.flows] == [_stable(flow) for flow in backward.flows]
    assert forward.events == backward.events == []


def test_linking_again_adds_nothing() -> None:
    run = _Run(_PAIR)
    before = [_stable(finding) for finding in run.findings]

    again = _apply(run.findings, run.summaries, run.files)

    assert again.added == 0
    assert [_stable(finding) for finding in run.findings] == before


def test_resumed_findings_are_not_duplicated() -> None:
    run = _Run(_PAIR)
    # a checkpoint written after the link step: findings and summaries restored from JSON
    restored_findings = [
        Finding.model_validate(json.loads(finding.model_dump_json())) for finding in run.findings
    ]
    state = json.loads(json.dumps({SUMMARY_STATE_KEY: run.summaries.to_state()}))
    restored_summaries = CrossModuleSummaries()
    restored_summaries.restore(state[SUMMARY_STATE_KEY])

    outcome = _apply(restored_findings, restored_summaries, run.files)

    assert outcome.added == 0 and restored_summaries.rejected == 0
    assert [_stable(finding) for finding in restored_findings] == [
        _stable(finding) for finding in run.findings
    ]


def test_restored_summaries_link_exactly_like_fresh_ones() -> None:
    fresh = _Run(_PAIR)
    unlinked = _Run(_PAIR, link=False)
    restored = CrossModuleSummaries()
    restored.restore(json.loads(json.dumps(unlinked.summaries.to_state())))

    outcome = _apply(unlinked.findings, restored, unlinked.files)

    assert outcome.added == 1
    assert [_stable(flow) for flow in unlinked.flows] == [_stable(flow) for flow in fresh.flows]


def test_retried_asset_replaces_its_summary() -> None:
    run = _Run(_PAIR, link=False)
    analyzer = _analyzer()
    for asset in run.assets:
        retried = analyzer.analyze_asset_standalone(asset.model_copy(deep=True), None, None)
        assert run.summaries.add(getattr(retried, "cross_module_summary", None)) is True

    assert len(run.summaries) == 2
    assert _apply(run.findings, run.summaries, run.files).added == 1
    assert len(run.flows) == 1


def test_summary_of_a_stale_file_version_is_never_linked() -> None:
    stale = _Run(_PAIR, link=False)
    # the exporting file changed after its summary was taken: same URL, new content
    current_origin = _asset(_BASE + "origin.js", 'export const selected = "static";\n')
    _origin, view = stale.assets
    findings = [finding for finding in stale.findings if finding.evidence.file_url == view.url]

    outcome = _apply(
        findings, stale.summaries, analyzed_files([current_origin, view])
    )

    assert outcome.added == 0 and outcome.events == []
    assert [finding.value_type for finding in findings] == ["dom_html_sink"]

    # ... and a stale summary of the importing file is ignored as well
    current_view = _asset(_BASE + "view.js", "document.title = 'x';\n")
    outcome = _apply(
        [], stale.summaries, analyzed_files([stale.assets[0], current_view])
    )
    assert outcome.added == 0


def test_journal_findings_are_extended_and_not_duplicated(tmp_path: Any) -> None:
    run = _Run(_PAIR, link=False)
    journal = JournalFindings(
        AnalysisFindingJournal(tmp_path / "journal", job_id="wpl-link", cipher=AESGCM(b"k" * 32))
    )
    journal.extend(run.findings)

    outcome = _apply(journal, run.summaries, run.files)

    assert outcome.added == 1
    assert [finding.value_type for finding in journal] == ["dom_html_sink", "taint_flow"]
    assert _apply(journal, run.summaries, run.files).added == 0
    assert len(journal) == 2


# ----------------------------------------------------------------- summary registry


def test_registry_rejects_malformed_summaries() -> None:
    run = _Run(_PAIR, link=False)
    (origin_summary,) = [item for item in run.summaries.to_state() if "exports" in item]
    (view_summary,) = [item for item in run.summaries.to_state() if "import_sinks" in item]

    def changed(summary: dict[str, Any], path: tuple[Any, ...], value: Any) -> dict[str, Any]:
        copy = json.loads(json.dumps(summary))
        target = copy
        for step in path[:-1]:
            target = target[step]
        if value is ...:
            del target[path[-1]]
        else:
            target[path[-1]] = value
        return copy

    malformed = [
        "not a summary",
        {},
        changed(origin_summary, ("version",), 2),
        changed(origin_summary, ("file_hash",), ""),
        changed(origin_summary, ("is_first_party",), "yes"),
        changed(origin_summary, ("exports", 0, "source_line"), 0),
        changed(origin_summary, ("exports", 0, "source_line"), True),
        changed(origin_summary, ("exports", 0, "kind"), ...),
        changed(origin_summary, ("exports", 0, "sanitizers"), "html"),
        changed(origin_summary, ("exports",), {"0": {}}),
        changed(view_summary, ("import_sinks", 0, "specifier"), "./" + "x" * 5000),
        changed(view_summary, ("import_sinks", 0, "evidence", "line"), 7),
        changed(view_summary, ("import_sinks", 0, "evidence", "file_hash"), "other"),
        changed(view_summary, ("import_sinks", 0, "evidence"), {"line": "x"}),
        changed(view_summary, ("import_sinks", 0, "nav_filtered"), 1),
        changed(view_summary, ("import_sinks", 0, "sink_surfaced"), ...),
        changed(view_summary, ("import_sinks", 0, "sink_surfaced"), "yes"),
        changed(view_summary, ("file_metadata",), ...),
        changed(view_summary, ("indirect_exports",), "name"),
    ]
    registry = CrossModuleSummaries()

    for summary in malformed:
        assert registry.add(summary) is False
    registry.restore({"not": "a list"})
    registry.restore([origin_summary, "junk", view_summary])
    registry.restore(None)

    assert registry.rejected == len(malformed) + 2
    assert len(registry) == 2
    findings: list[Finding] = []
    flows, events = link_cross_module_flows(registry, run.files)
    assert len(flows) == 1
    assert events == [
        {
            "component": "cross_module_taint",
            "reason": "summary_invalid",
            "partial_results": True,
            "affected_count": len(malformed) + 2,
        }
    ]
    assert findings == []


def test_registry_ignores_assets_without_a_summary() -> None:
    registry = CrossModuleSummaries()

    assert registry.add(None) is False
    assert len(registry) == 0 and registry.rejected == 0 and registry.to_state() == []
    assert _apply([], registry, []) == _Applied(0, [])


def test_link_work_is_linear_in_sinks_and_exporter_imports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The cycle check resolves the imports of an exporting module once, not once per sink."""
    run = _Run(_PAIR, link=False)
    origin, view = (
        next(summary for summary in run.summaries if summary["file_url"] == _BASE + name)
        for name in ("origin.js", "view.js")
    )
    exporter = copy.deepcopy(origin)
    exporter["relative_imports"] = [f"./m{index}.js" for index in range(50)]
    summaries = CrossModuleSummaries()
    assert summaries.add(exporter)
    files = [AnalyzedFile(exporter["file_url"], exporter["file_hash"])]
    (record,) = view["import_sinks"]
    for number in range(3):
        importer = copy.deepcopy(view)
        importer["file_url"] = f"{_BASE}view{number}.js"
        importer["file_hash"] = f"{number:064x}"
        importer["import_sinks"] = [
            {
                **copy.deepcopy(record),
                "sink_column": column,
                "evidence": {
                    **record["evidence"],
                    "column": column,
                    "file_url": importer["file_url"],
                    "file_hash": importer["file_hash"],
                },
            }
            for column in range(8)
        ]
        assert summaries.add(importer)
        files.append(AnalyzedFile(importer["file_url"], importer["file_hash"]))
    resolutions: list[tuple[str, str]] = []
    resolve = cross_module_taint._FileIndex.resolve

    def counting(index: Any, importer_url: str, specifier: str) -> Any:
        resolutions.append((importer_url, specifier))
        return resolve(index, importer_url, specifier)

    monkeypatch.setattr(cross_module_taint._FileIndex, "resolve", counting)

    flows, events = link_cross_module_flows(summaries, files)

    assert len(flows) == 3 * 8 and events == []
    # one resolution per import sink, plus each import of the exporter once for all its sinks
    assert len(resolutions) == 3 * 8 + 50
    assert len(set(resolutions)) == 3 + 50


def test_analyzed_files_skips_assets_without_an_identity() -> None:
    assets = [
        JSAsset(url="https://a.example/x.js", content_hash="h1"),
        JSAsset(url="https://a.example/y.js", content_hash=""),
        JSAsset(
            url="https://a.example/z.js",
            content_hash="h3",
            provenance=[
                AssetProvenance(url="https://a.example/z.js"),
                AssetProvenance(url="https://a.example/copy/z.js"),
                AssetProvenance(url=""),
            ],
        ),
    ]

    assert analyzed_files(assets) == [
        AnalyzedFile("https://a.example/x.js", "h1", ()),
        AnalyzedFile("https://a.example/z.js", "h3", ("https://a.example/copy/z.js",)),
    ]
