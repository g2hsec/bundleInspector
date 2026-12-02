"""FIX-R4T2 item 1 (R4-04) in local analysis: isolated execution analyzes each original source of a
script's map as its own work item and reports the same findings as the in-process analysis."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core import local_asset_execution as execution

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("local virtual source fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _bundle(directory: Path) -> Path:
    originals = sorted(path for path in _CORPUS.rglob("*.js") if path.is_file())[:3]
    script = directory / "app.js"
    script.write_text('fetch("/api/local-generated", {method: "POST"});\n//# sourceMappingURL=app.js.map\n',
                      encoding="utf-8")
    (directory / "app.js.map").write_text(json.dumps({
        "version": 3, "file": "app.js", "names": [], "mappings": "AAAA",
        "sources": [f"webpack:///src/{path.name}" for path in originals],
        "sourcesContent": [path.read_text(encoding="utf-8") for path in originals],
    }), encoding="utf-8")
    return script


async def _findings(tmp_path: Path, execution: str):
    work = tmp_path / execution
    work.mkdir()
    config = Config(
        cache_dir=work / "cache", temp_dir=work / "temp", job_id=f"local-virtual-{execution}",
        performance={"execution": execution},
    )
    config.parser.resolve_sourcemaps = True
    report = await cli._run_local_analysis(
        paths=[str(_bundle(work))], recursive=False, include_json=False, verbose=False, quiet=True,
        config=config,
    )
    rows = sorted(
        (
            finding.rule_id, finding.extracted_value, finding.evidence.original_file_url or "",
            bool(finding.metadata.get("virtual_source")),
        )
        for finding in report.findings
    )
    issues = sorted(issue.code for issue in report.completeness.issues)
    return rows, issues


async def test_isolated_local_analysis_reports_the_sources_like_the_in_process_one(tmp_path, monkeypatch):
    real_runner = execution.run_configured_asset_slots
    dispatched: list[tuple[str, int]] = []

    async def counting_runner(task, payloads, **options):
        payloads = list(payloads)
        dispatched.append((task.__name__, len(payloads)))
        return await real_runner(task, payloads, **options)

    monkeypatch.setattr(execution, "run_configured_asset_slots", counting_runner)
    isolated, isolated_issues = await _findings(tmp_path, "isolated")
    # The three original sources ran as their own work items (real worker processes), then the script.
    assert dispatched == [("analyze_local_virtual_source", 3), ("analyze_local_asset_task", 1)]
    legacy, legacy_issues = await _findings(tmp_path, "legacy")
    assert any(virtual for *_row, virtual in isolated)
    assert isolated == legacy
    assert isolated_issues == legacy_issues
