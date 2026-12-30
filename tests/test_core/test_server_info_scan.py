"""Server information in whole scans: no extra request, isolation, resume, storage and other outputs."""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config, ServerInfoConfig
from bundleInspector.core.orchestrator import BundleInspector, Orchestrator
from bundleInspector.core.partial_publication import (
    PartialPublicationUnavailable,
    adapt_partial_checkpoint,
)
from bundleInspector.core.resume_policy import (
    build_local_resume_signature,
    build_remote_resume_signature,
)
from bundleInspector.core.server_info.facts import FactStore
from bundleInspector.core.server_info.observer import ServerInfoObserver
from bundleInspector.core.server_info.state import ServerInfoState
from bundleInspector.core.terminal_analysis import (
    capture_terminal_analysis,
    capture_terminal_analysis_journal,
    reconstruct_terminal_report,
)
from bundleInspector.reporter.redaction import sanitize_finding_copy, sanitize_report_copy
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.checkpoint_snapshot import load_authenticated_checkpoint
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import (
    PipelineCheckpoint,
    Report,
    TerminalAnalysisPublicationSnapshotV1,
    TerminalAnalysisPublicationSnapshotV2,
)
from tests.fixtures.report_rows import comparable_metadata
from tests.fixtures.server_info import SiteServer, filled_report, filled_server_info, observe, page
from tests.test_core.test_terminal_analysis import _checkpoint, _terminal_report

SECRET_COOKIE = "c0de0123456789abcdefc0de00"


def _config(cache: Path, *, resume: bool = False, **server_info: Any) -> Config:
    config = Config(server_info=ServerInfoConfig(**server_info))
    config.crawler.use_headless = False
    config.cache_dir, config.job_id, config.resume = cache, "server-info", resume
    return config


def _scan(url: str, config: Config) -> Report:
    report = asyncio.run(BundleInspector(config).scan([url]))
    assert isinstance(report, Report)
    return report


def _finding_rows(report: Report) -> list[dict[str, Any]]:
    def without_run_values(value: Any) -> Any:
        if isinstance(value, dict):
            return {key: without_run_values(item) for key, item in value.items()
                    if key not in {"id", "correlation_ids", "created_at"}}
        return [without_run_values(item) for item in value] if isinstance(value, list) else value

    rows = [
        without_run_values(
            {**finding.model_dump(mode="json"), "metadata": comparable_metadata(finding, report.findings)}
        )
        for finding in report.findings
    ]
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def _products(report: Report) -> dict[str, tuple[str, str]]:
    assert report.server_info is not None
    (host,) = report.server_info.hosts
    return {f"{item.layer}/{item.product_id}": (item.level, item.version.text if item.version else "")
            for item in host.products}


@pytest.fixture(scope="module")
def site() -> Iterator[SiteServer]:
    with SiteServer() as server:
        yield server


@pytest.fixture(scope="module")
def normal(site: SiteServer, tmp_path_factory: pytest.TempPathFactory) -> tuple[Report, Counter[Any]]:
    """The undisturbed scan the others are compared with, and its requests."""
    site.requests.clear()
    report = _scan(site.url, _config(tmp_path_factory.mktemp("normal")))
    return report, Counter(site.requests)


def test_a_default_scan_sends_the_same_requests_and_finds_the_same(
    site: SiteServer, normal: tuple[Report, Counter[Any]], tmp_path: Path,
) -> None:
    with_information, requests = normal
    site.requests.clear()
    without = _scan(site.url, _config(tmp_path, enabled=False))
    assert without.server_info is None and "server_info" not in without.model_dump()
    assert Counter(site.requests) == requests and requests
    assert _finding_rows(without) == _finding_rows(with_information) and without.findings
    assert without.completeness.status == with_information.completeness.status
    found = _products(with_information)
    assert found["front/nginx"] == ("confirmed", "1.24.0")
    assert found["app/php"] == ("high", "8.2.1") and found["app/wordpress"][1] == "6.5.2"
    assert found["client/jquery"][1] == "3.7.1"
    assert with_information.server_info is not None
    # Every lane contributes: a missing manifest or source map is an answer of the server, too.
    responses = with_information.server_info.hosts[0].responses
    assert responses["2xx"] >= 2 and responses["4xx"] >= 1
    assert SECRET_COOKIE not in with_information.model_dump_json(include={"server_info", "completeness", "warnings"})
    stored = list(Path(with_information.config["cache_dir"]).rglob("*.json"))
    assert stored and not any(SECRET_COOKIE in path.read_text("utf-8", errors="replace") for path in stored)


def _raise(*args: object, **kwargs: object) -> None:
    raise RuntimeError("broken")


@pytest.mark.parametrize("target", ["hook", "matching", "body", "script", "judge", "state"])
def test_a_failure_costs_only_the_server_information(
    target: str, site: SiteServer, normal: tuple[Report, Counter[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    good, requests = normal
    owner, name = {
        "hook": (ServerInfoObserver, "_observe_response"), "body": (ServerInfoObserver, "_observe_body"),
        "script": (ServerInfoObserver, "_observe_script"), "state": (FactStore, "to_state"),
        "matching": (__import__("bundleInspector.core.server_info.matching", fromlist=["x"]), "matching_signatures"),
        "judge": (__import__("bundleInspector.core.orchestrator", fromlist=["x"]), "build_server_info"),
    }[target]
    site.requests.clear()
    monkeypatch.setattr(owner, name, _raise)
    broken = _scan(site.url, _config(tmp_path))
    assert Counter(site.requests) == requests
    assert _finding_rows(broken) == _finding_rows(good)
    assert [asset.content_hash for asset in broken.assets] == [asset.content_hash for asset in good.assets]
    assert broken.completeness.status == good.completeness.status
    added = {issue.code for issue in broken.completeness.issues} - {issue.code for issue in good.completeness.issues}
    assert added == {"server_info_incomplete"}
    (note,) = [issue for issue in broken.completeness.issues if issue.code == "server_info_incomplete"]
    assert note.details["reason"] == "internal_error"
    assert broken.server_info is not None and broken.server_info.state == "partial"


def _comparable(report: Report) -> Any:
    """A resumed scan repeats failed source-map requests, so the numbers of answers differ."""
    assert report.server_info is not None
    data = report.server_info.model_dump(mode="json")
    data.pop("counts")
    for host in data["hosts"]:
        host.pop("responses")
        for entry in host["evidence"]:
            entry.pop("count")
    return data


@pytest.mark.parametrize("stage", [
    "_stage_download", "_stage_normalize", "_stage_parse", "_stage_analyze", "_stage_correlate", "_stage_report"])
def test_an_interrupted_scan_keeps_what_it_saw(
    stage: str, site: SiteServer, normal: tuple[Report, Counter[Any]], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Interrupted(Exception):
        pass

    async def stop(*args: object, **kwargs: object) -> None:
        raise Interrupted

    with monkeypatch.context() as patch:
        patch.setattr(Orchestrator, stage, stop)
        with pytest.raises(Interrupted):
            _scan(site.url, _config(tmp_path))
    site.requests.clear()
    resumed = _scan(site.url, _config(tmp_path, resume=True))
    assert ("GET", "/") not in {request[:2] for request in site.requests} or stage == "_stage_download"
    assert _comparable(resumed) == _comparable(normal[0])


def test_a_finished_report_is_reused_only_for_the_same_probes(
    site: SiteServer, normal: tuple[Report, Counter[Any]],
) -> None:
    default = build_remote_resume_signature(Config())
    assert default == build_remote_resume_signature(Config(server_info=ServerInfoConfig()))
    probing = Config(server_info=ServerInfoConfig(probes=["icon"]))
    assert build_remote_resume_signature(probing) != default
    local = {"recursive": True, "include_json": False}
    assert build_local_resume_signature(probing, **local) == build_local_resume_signature(Config(), **local)
    first, _ = normal
    site.requests.clear()
    again = _scan(site.url, _config(Path(first.config["cache_dir"]), resume=True))
    assert not site.requests and again.server_info == first.server_info


def test_the_saved_configuration_has_no_section_for_the_defaults() -> None:
    assert "server_info" not in Config().to_dict()
    changed = Config(server_info=ServerInfoConfig(probes=["dns", "icon", "icon"]))
    assert changed.to_dict()["server_info"]["probes"] == ["icon", "dns"]
    assert Config(**json.loads(json.dumps(changed.to_dict()))).server_info == changed.server_info


# --- stored forms --------------------------------------------------------------------------------


def test_terminal_snapshot_keeps_the_section() -> None:
    report = _terminal_report()
    plain = capture_terminal_analysis(report)
    report.server_info = filled_server_info()
    snapshot = capture_terminal_analysis(report)
    assert type(snapshot) is TerminalAnalysisPublicationSnapshotV1
    assert snapshot.analysis_revision != plain.analysis_revision
    back = TerminalAnalysisPublicationSnapshotV1.model_validate_json(snapshot.model_dump_json())
    assert reconstruct_terminal_report(back).server_info == report.server_info
    # A snapshot of an earlier version has no such key, and stays readable with its revision.
    assert "server_info" not in json.loads(plain.model_dump_json())
    assert reconstruct_terminal_report(plain).server_info is None


async def test_journal_snapshot_keeps_the_section(tmp_path: Path) -> None:
    report = _terminal_report()
    report.server_info = filled_server_info()
    report.findings[0] = sanitize_finding_copy(report.findings[0])
    expected = capture_terminal_analysis(report)
    JobRepository(tmp_path).register_owner(report.job_id, "local")
    store = FindingStore(tmp_path / report.job_id)
    journal = await store.create_analysis_finding_journal(report.job_id)
    rows = journal_module.JournalFindings(journal, journal.append(report.findings))
    compact = capture_terminal_analysis_journal(report.model_copy(update={"findings": []}), rows)
    assert type(compact) is TerminalAnalysisPublicationSnapshotV2 and compact.server_info == report.server_info
    checkpoint = _checkpoint(expected).model_copy(update={
        "schema_version": 4, "finding_blocks": list(compact.finding_blocks), "terminal_analysis_snapshot": compact})
    await store.store_checkpoint(PipelineCheckpoint.model_validate_json(checkpoint.model_dump_json()))
    stored = [await store.get_checkpoint(), (await load_authenticated_checkpoint(tmp_path, report.job_id)).checkpoint]
    for back in stored:
        assert back is not None and back.terminal_analysis_snapshot is not None
        assert back.terminal_analysis_snapshot.analysis_revision == expected.analysis_revision
        assert reconstruct_terminal_report(back.terminal_analysis_snapshot).server_info == report.server_info
    with pytest.raises(ValueError, match="revision"):
        compact.model_copy(update={"server_info": None}).validate_snapshot()


def test_every_report_field_reaches_the_snapshots() -> None:
    """A field a snapshot does not know silently vanishes from a report that is built from it."""
    renamed = {"id", "config", "created_at", "completed_at"}  # `report_...` in a snapshot
    computed = {"summary"}
    private = {"dashboard_join_context", "source_redaction_authority"}  # never written
    for snapshot in (TerminalAnalysisPublicationSnapshotV1, TerminalAnalysisPublicationSnapshotV2):
        fields = set(snapshot.model_fields)
        assert {f"report_{name}" for name in renamed} <= fields
        extra = {"findings"} if snapshot is TerminalAnalysisPublicationSnapshotV2 else set()  # stored as blocks
        assert set(Report.model_fields) - fields == renamed | computed | private | extra


@pytest.mark.parametrize("stream", [False, True])
async def test_stored_reports_keep_the_section(tmp_path: Path, stream: bool) -> None:
    for name, section in (("with", filled_server_info()), ("without", None)):
        report = _terminal_report()
        report.server_info = section
        await FindingStore(tmp_path / name, **({"stream_reports": True} if stream else {})).store_report(report)
        back = await FindingStore(tmp_path / name).get_latest_report()
        assert back is not None and back.server_info == section


def test_redaction_keeps_every_field() -> None:
    report = filled_report()
    clean = sanitize_report_copy(report)
    assert clean.server_info == report.server_info and clean.server_info is not report.server_info


# --- interrupted before the first script -----------------------------------------------------------


@pytest.mark.parametrize("assets", [False, True])
async def test_partial_publication(tmp_path: Path, assets: bool) -> None:
    state = await asyncio.to_thread(observe, [page(200, "", Server="nginx/1.24.0")])
    checkpoint = PipelineCheckpoint(
        job_id="checkpoint-job", stage="crawl", seed_urls=["https://app.example.com/"],
        asset_hashes=["a" * 64] if assets else [], stage_state={"server_info": state.to_state()})
    JobRepository(tmp_path).register_owner(checkpoint.job_id, "local")
    await FindingStore(tmp_path / checkpoint.job_id).store_checkpoint(checkpoint)
    snapshot = await load_authenticated_checkpoint(tmp_path, checkpoint.job_id)
    if assets:
        with pytest.raises(PartialPublicationUnavailable):
            await adapt_partial_checkpoint(snapshot)
        return
    report, _ = await adapt_partial_checkpoint(snapshot)
    assert report.server_info is not None
    assert [product.product_id for product in report.server_info.hosts[0].products] == ["nginx"]


def test_a_probe_ledger_of_a_later_version_is_not_misread() -> None:
    """The state of this version knows no probe results; it refuses what it cannot keep."""
    state = observe([page(200, "", Server="nginx")])
    stored = state.to_state()
    assert stored is not None and stored["probed"] == {}
    again = ServerInfoState(ServerInfoConfig())
    again.restore(json.loads(json.dumps({**stored, "version": 99})))
    assert not again.facts.hosts and again.reason() == "internal_error"
