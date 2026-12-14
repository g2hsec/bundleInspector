"""F-03 §9.1 item 4 (scan pipeline): global member paths linked across the scripts of one page.

The worker-pool path, the in-process serial path, the isolated executor and a resumed job report
the same re-templated request: the member-path summaries ride in the per-asset link summaries,
are kept in the checkpoint, and are linked at the start of correlation. Scripts of different
pages never link.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.correlator.member_path_linker import RESOLUTION_METADATA_KEY
from bundleInspector.correlator.module_export_linker import MODULE_EXPORT_STATE_KEY
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.rules.location_urls import (
    MAX_PATH_WRITES,
    MEMBER_PATH_BUDGET_EXHAUSTED,
    MEMBER_PATH_SUMMARY_KEY,
)
from bundleInspector.storage.models import Finding, JSAsset, JSReference, Report

PAGE = "https://example.com/nexus/"
OTHER = "https://example.com/other/"
_STATIC = "https://example.com/static/"
DEFINE = (
    "NX.direct.api.PROVIDER_BASE_URL =\n"
    "window.location.protocol + '//' + window.location.host + '/' +\n"
    "(window.location.pathname.split('/').length > 2 ?\n"
    "window.location.pathname.replace(/^\\/|\\/$/g, '') + '/' : '') + 'service/extdirect';\n"
)
READ = "fetch(NX.direct.api.PROVIDER_BASE_URL, {method: 'POST', body: '{}'});\n"
TEMPLATE = "${location.origin}/${contextPath}service/extdirect"
ABSOLUTE = "https://example.com/nexus/service/extdirect"


class _NoCollector:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    async def __aenter__(self) -> _NoCollector:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def collect(self, url: str, scope: Any) -> Any:
        if False:  # pragma: no cover - keeps this an async generator
            yield None


def _files(**overrides: str) -> dict[str, tuple[str, str]]:
    """File URL -> (source, the page that loaded it)."""
    pages = {"a.js": PAGE, "b.js": PAGE, **overrides}
    sources = {"a.js": DEFINE, "b.js": READ}
    return {_STATIC + name: (sources[name], pages[name]) for name in ("a.js", "b.js")}


def _orchestrator(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    job_id: str,
    files: dict[str, tuple[str, str]],
    *,
    resume: bool = False,
    serial: bool = False,
    isolated: bool = False,
) -> Orchestrator:
    config = Config(
        crawler=CrawlerConfig(use_headless=False, max_depth=0),
        performance=(
            {"execution": "isolated", "workers": 1, "worker_start_timeout_s": 60.0}
            if isolated
            else {}
        ),
    )
    config.cache_dir = tmp_path / "cache"
    config.job_id = job_id
    config.resume = resume
    config.ensure_dirs()
    orchestrator = Orchestrator(config)
    urls = list(files)

    class _Static(_NoCollector):
        async def collect(self, url: str, scope: Any) -> Any:
            for item in urls:
                page = files[item][1]
                yield JSReference(url=item, initiator=page, load_context=page)

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url: (True, "OK"))
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", _Static)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", _NoCollector)

    async def _download(ref: JSReference) -> JSAsset:
        content = files[ref.url][0].encode("utf-8")
        asset = JSAsset(
            url=ref.url,
            content=content,
            size=len(content),
            content_hash="",
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
        )
        asset.compute_hash()
        return asset

    monkeypatch.setattr(orchestrator, "_download_js", _download)
    if serial:
        # An instance-level collaborator selects the in-process serial analysis path.
        analyze = orchestrator.rule_engine.analyze
        monkeypatch.setattr(orchestrator.rule_engine, "analyze", lambda ir, context: analyze(ir, context))
    return orchestrator


def _requests(report: Report) -> list[Finding]:
    return [finding for finding in report.findings if finding.value_type == "api_endpoint"]


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(
        mode="json", exclude={"id", "created_at", "correlation_ids", "cluster_id"},
    )


def _member_issues(report: Report) -> list[tuple[Any, Any]]:
    return [
        (issue.details.get("reason"), issue.details.get("limit"))
        for issue in report.completeness.issues
        if issue.details.get("component") == "location_urls" and issue.details.get("phase") == "member_paths"
    ]


def _linked(report: Report) -> Finding:
    (request,) = _requests(report)
    assert request.extracted_value == TEMPLATE
    assert request.evidence.file_url == _STATIC + "b.js"
    resolution = request.metadata["url_resolution"]
    assert resolution["resolution"] == "location"
    assert request.metadata["request_reconstruction"]["url"] == resolution
    assert [(item["url"], item["page_url"], item["condition"]) for item in resolution["absolute"]] == [
        (ABSOLUTE, PAGE, "V1"),
    ]
    (reference,) = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert reference["location"]["asset_url"] == _STATIC + "a.js"
    return request


@pytest.mark.asyncio
async def test_worker_and_serial_paths_link_the_page_scripts_in_any_order(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = _files()
    worker = await _orchestrator(monkeypatch, tmp_path, "worker", files).run([PAGE])
    inverted = await _orchestrator(
        monkeypatch, tmp_path, "inverted", dict(reversed(list(files.items()))),
    ).run([PAGE])
    serial_run = _orchestrator(monkeypatch, tmp_path, "serial", files, serial=True)
    serial = await serial_run.run([PAGE])

    request = _linked(worker)
    for other in (inverted, serial):
        assert [_stable(item) for item in _requests(other)] == [_stable(request)]
    state = serial_run._module_export_summaries.to_state()
    assert sorted(summary["file_url"] for summary in state if MEMBER_PATH_SUMMARY_KEY in summary) == sorted(files)
    (definition,) = [finding for finding in serial.findings if finding.value_type == "base_url"]
    assert {"asset_url": _STATIC + "b.js", "line": 1, "column": 6, "kind": "fetch"} in definition.metadata["readers"]
    for report in (worker, inverted, serial):
        assert _member_issues(report) == []


@pytest.mark.asyncio
async def test_isolated_executor_carries_the_summaries_and_resumes_without_relinking(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = _files()
    isolated_run = _orchestrator(monkeypatch, tmp_path, "isolated", files, isolated=True)
    isolated = await isolated_run.run([PAGE])
    resumed_run = _orchestrator(monkeypatch, tmp_path, "isolated", files, isolated=True, resume=True)
    resumed = await resumed_run.run([PAGE])

    assert resumed_run._module_export_summaries.to_state() == isolated_run._module_export_summaries.to_state()
    request = _linked(isolated)
    assert [_stable(item) for item in _requests(resumed)] == [_stable(request)]


@pytest.mark.asyncio
async def test_resume_restores_the_summaries_and_links_once(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = _files()
    interrupted = _orchestrator(monkeypatch, tmp_path, "resume", files)

    async def _crash(findings: Any) -> Any:
        raise RuntimeError("stopped before correlation")

    monkeypatch.setattr(interrupted, "_stage_correlate", _crash)
    with pytest.raises(RuntimeError, match="stopped before correlation"):
        await interrupted.run([PAGE])
    assert interrupted._finding_store is not None
    checkpoint = await interrupted._finding_store.get_checkpoint()
    assert checkpoint is not None
    stored = checkpoint.stage_state[MODULE_EXPORT_STATE_KEY]
    assert sorted(summary["file_url"] for summary in stored if MEMBER_PATH_SUMMARY_KEY in summary) == sorted(files)
    # the checkpointed findings are the per-file results: nothing linked yet
    assert [finding.extracted_value for finding in checkpoint.findings if finding.value_type == "api_endpoint"] == [
        "${dynamic}"
    ]

    reports = []
    for _attempt in range(2):
        resumed = _orchestrator(monkeypatch, tmp_path, "resume", files, resume=True)

        async def _unexpected(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - assertion path
            raise AssertionError("analysis must not run again on resume")

        monkeypatch.setattr(resumed, "_stage_analyze", _unexpected)
        reports.append(await resumed.run([PAGE]))
        assert resumed._module_export_summaries.to_state() == stored

    first, second = reports
    request = _linked(first)
    assert [_stable(item) for item in _requests(second)] == [_stable(request)]
    assert len(second.findings) == len(first.findings)


@pytest.mark.asyncio
async def test_scripts_of_different_pages_are_not_linked(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    report = await _orchestrator(
        monkeypatch, tmp_path, "pages", _files(**{"b.js": OTHER}), serial=True,
    ).run([PAGE])

    (request,) = _requests(report)
    assert request.extracted_value == "${dynamic}"
    assert RESOLUTION_METADATA_KEY not in request.metadata
    assert _member_issues(report) == []


@pytest.mark.asyncio
async def test_a_path_over_budget_is_disclosed_in_the_public_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    many = "\n".join(
        f"NX.direct.api.PROVIDER_BASE_URL = 'https://h{index}.example.com/rpc';" for index in range(9)
    )
    files = {_STATIC + "a.js": (many, PAGE), _STATIC + "b.js": (READ, PAGE)}

    report = await _orchestrator(monkeypatch, tmp_path, "budget", files, serial=True).run([PAGE])

    (request,) = _requests(report)
    assert request.extracted_value == "${dynamic}"
    assert _member_issues(report) == [(MEMBER_PATH_BUDGET_EXHAUSTED, MAX_PATH_WRITES)]
    (issue,) = [
        item for item in report.completeness.issues
        if item.details.get("component") == "location_urls" and item.details.get("phase") == "member_paths"
    ]
    public = PublicReportProjector._public_issue_payload(issue)
    assert public["code"] == "rule_analysis_incomplete"
    assert public["details"]["component"] == "location_urls"
    assert public["details"]["phase"] == "member_paths"
    assert public["details"]["reason"] == MEMBER_PATH_BUDGET_EXHAUSTED


VALUE_WRITE = 'window.APP_CLIENT_ID = "web-portal"; window.APP_TENANT = "acme";\n'
VALUE_READ = (
    'fetch("/api/orders", {method: "POST", headers: {"X-Client-Id": window.APP_CLIENT_ID}, '
    "body: JSON.stringify({tenant: window.APP_TENANT})});\n"
)


@pytest.mark.asyncio
async def test_header_and_body_values_link_on_every_path_and_resume_once(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = {_STATIC + "a.js": (VALUE_WRITE, PAGE), _STATIC + "b.js": (VALUE_READ, PAGE)}
    worker = await _orchestrator(monkeypatch, tmp_path, "values-worker", files).run([PAGE])
    serial = await _orchestrator(monkeypatch, tmp_path, "values-serial", files, serial=True).run([PAGE])
    isolated = await _orchestrator(monkeypatch, tmp_path, "values-iso", files, isolated=True).run([PAGE])
    resumed = await _orchestrator(
        monkeypatch, tmp_path, "values-iso", files, isolated=True, resume=True,
    ).run([PAGE])

    (request,) = _requests(worker)
    reconstruction = request.metadata["request_reconstruction"]
    assert reconstruction["headers"][0]["value"] == "web-portal"
    assert reconstruction["headers"][0]["source"] == "member_path"
    assert reconstruction["body"]["text"] == '{"tenant":"acme"}'
    assert reconstruction["placeholders"] == []
    assert request.metadata["request_contract"]["headers"] == {"X-Client-Id": "web-portal"}
    assert [item["target"] for item in request.metadata[RESOLUTION_METADATA_KEY]["references"]] == [
        "header", "body",
    ]
    for other in (serial, isolated, resumed):
        assert [_stable(item) for item in _requests(other)] == [_stable(request)]
    assert _member_issues(worker) == []
