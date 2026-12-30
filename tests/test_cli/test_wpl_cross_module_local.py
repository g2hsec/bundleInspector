"""WP-L TNT-08 (local `analyze` path): DOM flows linked across ES modules end to end.

The acceptance pair through the real local pipeline: default and sink-only configuration, the
negatives of the remediation plan, file-order inversion, resume, the isolated executor, and the
reporters (JSON round trip, SARIF, chain view).
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli
import bundleInspector.core.local_asset_execution as execution
from bundleInspector.config import Config
from bundleInspector.core.completeness_semantics import coverage_class
from bundleInspector.correlator.cross_module_taint import (
    FLOW_COUNT_STATE_KEY,
    SUMMARY_STATE_KEY,
)
from bundleInspector.reporter.chain_view import build_chains, render_chains
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Finding, Report
from tests.fixtures.report_rows import comparable_metadata

_ORIGIN = "export const selected = location.hash.slice(1);\n"
_VIEW = (
    'import { selected } from "./origin.js";\n'
    'document.getElementById("panel").innerHTML = selected;\n'
)


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    return root


def _config(tmp_path: Path, job_id: str, *, isolated: bool = False, resume: bool = False) -> Config:
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id=job_id,
        performance={
            "execution": "isolated" if isolated else "legacy",
            "workers": 1,
            "worker_start_timeout_s": 60.0,
        },
    )
    config.resume = resume
    config.ensure_dirs()
    return config


async def _run(paths: list[Path], config: Config) -> Report:
    report = await cli._run_local_analysis(
        [str(path) for path in paths],
        recursive=True,
        include_json=False,
        verbose=False,
        quiet=True,
        config=config,
    )
    assert isinstance(report, Report)
    return report


def _flows(report: Report) -> list[Finding]:
    return [finding for finding in report.findings if finding.metadata.get("cross_module") is True]


def _stable(report: Report, finding: Finding) -> dict[str, Any]:
    # `correlation_ids` name the (random) ids of other findings of the same run.
    return {
        **finding.model_dump(mode="json", exclude={"created_at", "correlation_ids", "cluster_id"}),
        "metadata": comparable_metadata(finding, report.findings),
    }


def _cross_module_issues(report: Report) -> list[tuple[str, Any, Any]]:
    return [
        (issue.code, issue.details.get("reason"), issue.details.get("affected_count"))
        for issue in report.completeness.issues
        if issue.details.get("component") == "cross_module_taint"
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("categories", [None, ["sink"]], ids=["default-config", "sink-only"])
async def test_local_pair_yields_exactly_one_cross_module_flow(
    tmp_path: Path,
    categories: list[str] | None,
) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})
    config = _config(tmp_path, "pair")
    if categories is not None:
        config.rules.enabled_categories = categories

    report = await _run([source], config)

    (flow,) = _flows(report)
    origin_url = (source / "origin.js").as_uri()
    view_url = (source / "view.js").as_uri()
    assert [finding.value_type for finding in report.findings if finding.category.value == "sink"].count(
        "taint_flow"
    ) == 1
    assert (flow.evidence.file_url, flow.evidence.original_line or flow.evidence.line) == (view_url, 2)
    assert flow.metadata["source_location"]["file_url"] == origin_url
    assert flow.metadata["source_location"]["line"] == 1
    assert flow.metadata["confirmed"] is True
    assert flow.metadata["proof_scope"] == "static_dataflow"
    assert flow.meaning.execution == "unverified"
    assert flow.category.value == "sink"
    assert {asset.url for asset in report.assets} == {origin_url, view_url}
    assert _cross_module_issues(report) == []


@pytest.mark.asyncio
async def test_reporters_show_both_files(tmp_path: Path) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})
    report = await _run([source], _config(tmp_path, "reporters"))
    origin_url = (source / "origin.js").as_uri()
    view_url = (source / "view.js").as_uri()

    # JSON round trip keeps the source location of the other file
    exported = json.loads(JSONReporter().generate(report))
    (exported_flow,) = [
        finding for finding in exported["findings"] if finding["metadata"].get("cross_module")
    ]
    assert exported_flow["evidence"]["file_url"] == view_url
    assert exported_flow["evidence"]["line"] == 2
    assert exported_flow["metadata"]["source_location"]["file_url"] == origin_url
    assert exported_flow["metadata"]["flow_locations"]["source"]["file_url"] == origin_url
    assert exported_flow["meaning"]["execution"] == "unverified"

    # SARIF: two distinct artifact URIs in the code flow, before and after a JSON round trip
    for candidate in (report, Report.model_validate(exported)):
        sarif = json.loads(SARIFReporter().generate(candidate))
        (code_flow,) = [
            flow
            for result in sarif["runs"][0]["results"]
            for flow in result.get("codeFlows", [])
        ]
        locations = [
            step["location"]["physicalLocation"]
            for step in code_flow["threadFlows"][0]["locations"]
        ]
        assert [location["artifactLocation"]["uri"] for location in locations] == [
            origin_url,
            view_url,
        ]
        assert [location["region"]["startLine"] for location in locations] == [1, 2]

    # chain view names the source file next to the source line
    chains = build_chains(report)
    (chain,) = [chain for chain in chains if chain["kind"] == "confirmed"]
    assert chain["file"] == view_url
    text = render_chains(chains, report)
    assert "location @L1 in origin.js" in text
    assert "in origin.js" not in render_chains(chains)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "files",
    [
        # same-named export in a different module
        {
            "origin.js": 'export const selected = "static";\n',
            "other.js": _ORIGIN,
            "view.js": _VIEW,
        },
        # wrong relative path
        {"lib/origin.js": _ORIGIN, "view.js": _VIEW},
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
    ],
    ids=["same-name-other-module", "wrong-relative-path", "shadowed-local", "clean-overwrite"],
)
async def test_local_negatives_have_no_cross_module_flow(
    tmp_path: Path,
    files: dict[str, str],
) -> None:
    source = _write(tmp_path / "src", files)

    report = await _run([source], _config(tmp_path, "negative"))

    assert _flows(report) == []
    assert [finding for finding in report.findings if finding.value_type == "taint_flow"] == []
    assert _cross_module_issues(report) == []


@pytest.mark.asyncio
async def test_file_order_inversion_gives_the_identical_flow(tmp_path: Path) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})
    origin, view = source / "origin.js", source / "view.js"

    forward = await _run([origin, view], _config(tmp_path, "forward"))
    backward = await _run([view, origin], _config(tmp_path, "backward"))

    assert [asset.url for asset in forward.assets] == list(reversed([asset.url for asset in backward.assets]))
    assert len(_flows(forward)) == 1
    assert [_stable(forward, flow) for flow in _flows(forward)] == [
        _stable(backward, flow) for flow in _flows(backward)
    ]


@pytest.mark.asyncio
async def test_resume_neither_duplicates_nor_loses_the_flow(tmp_path: Path) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})

    fresh = await _run([source], _config(tmp_path, "resume"))
    checkpoint = await FindingStore(tmp_path / "cache" / "resume").get_checkpoint()
    resumed = await _run([source], _config(tmp_path, "resume", resume=True))
    again = await _run([source], _config(tmp_path, "resume", resume=True))

    assert checkpoint is not None
    assert checkpoint.stage_state[FLOW_COUNT_STATE_KEY] == 1
    assert sorted(
        Path(summary["file_url"]).name for summary in checkpoint.stage_state[SUMMARY_STATE_KEY]
    ) == ["origin.js", "view.js"]
    assert len(_flows(fresh)) == 1
    for report in (resumed, again):
        assert [_stable(report, flow) for flow in _flows(report)] == [
            _stable(fresh, flow) for flow in _flows(fresh)
        ]
        assert len(report.findings) == len(fresh.findings)
        assert report.completeness.model_dump() == fresh.completeness.model_dump()


@pytest.mark.asyncio
async def test_resume_after_an_input_change_links_only_current_files(tmp_path: Path) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})
    fresh = await _run([source], _config(tmp_path, "changed"))
    assert len(_flows(fresh)) == 1

    # the exporting module no longer exports a source value
    (source / "origin.js").write_text('export const selected = "static";\n', encoding="utf-8")
    resumed = await _run([source], _config(tmp_path, "changed", resume=True))

    assert _flows(resumed) == []
    assert [finding.value_type for finding in resumed.findings] == ["dom_html_sink"]


def _per_file(report: Report) -> list[dict[str, Any]]:
    return sorted(
        (
            {
                **finding.model_dump(mode="json", exclude={"id", "created_at", "correlation_ids", "cluster_id"}),
                "metadata": comparable_metadata(finding, report.findings),
            }
            for finding in report.findings
            if finding.metadata.get("cross_module") is not True
        ),
        key=lambda item: json.dumps(item, sort_keys=True, default=str),
    )


@pytest.mark.asyncio
async def test_isolated_executor_never_analyzes_in_the_parent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})
    legacy = await _run([source], _config(tmp_path, "legacy"))

    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("the isolated executor keeps analysis out of the parent process")

    monkeypatch.setattr(cli, "_build_analyzer", forbidden)
    monkeypatch.setattr("bundleInspector.parser.ir_builder.IRBuilder.from_parser_config", forbidden)
    isolated = await _run([source], _config(tmp_path, "isolated", isolated=True))
    resumed = await _run([source], _config(tmp_path, "isolated", isolated=True, resume=True))

    # A worker summary reaches this process only through an executor that hands it on
    # (`record_cross_module_summary`); without that the per-file results are complete and
    # nothing is linked -- never a guess, never a parent-side re-analysis.
    delivers = "record_cross_module_summary" in inspect.signature(
        execution.run_local_isolated_analysis
    ).parameters
    expected = [_stable(legacy, flow) for flow in _flows(legacy)] if delivers else []
    for report in (isolated, resumed):
        assert _per_file(report) == _per_file(legacy)
        assert [_stable(report, flow) for flow in _flows(report)] == expected
        assert _cross_module_issues(report) == []


@pytest.mark.asyncio
async def test_isolated_executor_that_hands_on_worker_summaries_links_and_resumes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = _write(tmp_path / "src", {"origin.js": _ORIGIN, "view.js": _VIEW})
    legacy = await _run([source], _config(tmp_path, "legacy"))
    real_executor = execution.run_local_isolated_analysis
    real_runner = execution.run_configured_asset_slots
    delivered: list[bool] = []

    async def delivering_executor(
        assets: Any,
        *,
        record_cross_module_summary: Any,
        **options: Any,
    ) -> Any:
        """The real executor, plus the hand-over of what each worker result already carries."""

        async def runner(task: Any, payloads: Any, *, on_result: Any, **settings: Any) -> Any:
            async def receive(slot: Any) -> Any:
                if slot.error is None:
                    summary = getattr(slot.value.findings, "cross_module_summary", None)
                    delivered.append(record_cross_module_summary(summary))
                return await on_result(slot)

            return await real_runner(task, payloads, on_result=receive, **settings)

        monkeypatch.setattr(execution, "run_configured_asset_slots", runner)
        try:
            return await real_executor(assets, **options)
        finally:
            monkeypatch.setattr(execution, "run_configured_asset_slots", real_runner)

    monkeypatch.setattr(execution, "run_local_isolated_analysis", delivering_executor)

    isolated = await _run([source], _config(tmp_path, "isolated", isolated=True))
    assert delivered == [True, True]
    resumed = await _run([source], _config(tmp_path, "isolated", isolated=True, resume=True))
    again = await _run([source], _config(tmp_path, "isolated", isolated=True, resume=True))

    # resumed jobs ran no worker: they link from the checkpointed summaries
    assert delivered == [True, True]
    (expected,) = _flows(legacy)
    for report in (isolated, resumed, again):
        assert [_stable(report, flow) for flow in _flows(report)] == [_stable(legacy, expected)]
        assert _per_file(report) == _per_file(legacy)
        assert len(report.findings) == len(legacy.findings)


@pytest.mark.asyncio
async def test_identical_copies_are_linked_at_the_analyzed_file(tmp_path: Path) -> None:
    files = {
        f"{directory}/{name}": content
        for directory in ("a", "b")
        for name, content in (("origin.js", _ORIGIN), ("view.js", _VIEW))
    }
    source = _write(tmp_path / "src", files)

    report = await _run([source], _config(tmp_path, "copies"))

    # byte-identical local files are analyzed once; the report lists every path
    assert len(report.assets) == 4
    (flow,) = _flows(report)
    directory = Path(flow.evidence.file_url).parent.name
    assert flow.metadata["source_location"]["file_url"].endswith(f"/{directory}/origin.js")
    sarif = json.loads(SARIFReporter().generate(report))
    (code_flow,) = [
        item for result in sarif["runs"][0]["results"] for item in result.get("codeFlows", [])
    ]
    assert len(code_flow["threadFlows"][0]["locations"]) == 2


@pytest.mark.asyncio
async def test_re_export_is_disclosed_as_an_unfollowed_link(tmp_path: Path) -> None:
    source = _write(
        tmp_path / "src",
        {
            "origin.js": _ORIGIN,
            "index.js": 'export * from "./origin.js";\n',
            "view.js": _VIEW.replace("./origin.js", "./index.js"),
        },
    )

    report = await _run([source], _config(tmp_path, "barrel"))

    assert _flows(report) == []
    assert _cross_module_issues(report) == [
        ("rule_analysis_incomplete", "re_export_not_followed", 1)
    ]
    (issue,) = [
        issue
        for issue in report.completeness.issues
        if issue.details.get("component") == "cross_module_taint"
    ]
    # the sink is still reported by its indicator, so the report loses no site
    assert issue.details["coverage_preserved"] is True
    assert coverage_class(issue) == "analysis_note"
