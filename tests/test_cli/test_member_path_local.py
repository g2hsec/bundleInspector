"""F-03 §9.1 item 4 (local `analyze` path): member paths linked across local script files.

Local files share a global namespace only as the scripts of the page ``--base-url`` names: with
it the reader is re-templated and concretized in that page; without it nothing is linked.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.correlator.member_path_linker import RESOLUTION_METADATA_KEY
from bundleInspector.correlator.module_export_linker import MODULE_EXPORT_STATE_KEY
from bundleInspector.rules.location_urls import MEMBER_PATH_SUMMARY_KEY
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Finding, Report

PAGE = "https://example.com/nexus/"
DEFINE = (
    "NX.direct.api.PROVIDER_BASE_URL =\n"
    "window.location.protocol + '//' + window.location.host + '/' +\n"
    "(window.location.pathname.split('/').length > 2 ?\n"
    "window.location.pathname.replace(/^\\/|\\/$/g, '') + '/' : '') + 'service/extdirect';\n"
)
READ = "fetch(NX.direct.api.PROVIDER_BASE_URL, {method: 'POST', body: '{}'});\n"
TEMPLATE = "${location.origin}/${contextPath}service/extdirect"


def _write(root: Path) -> tuple[Path, Path]:
    source = root / "app"
    source.mkdir()
    definer, reader = source / "a.js", source / "b.js"
    definer.write_text(DEFINE, encoding="utf-8")
    reader.write_text(READ, encoding="utf-8")
    return definer, reader


def _config(
    tmp_path: Path, job_id: str, *, base_url: str | None = PAGE, isolated: bool = False, resume: bool = False,
) -> Config:
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id=job_id,
        parser={"local_base_url": base_url},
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


def _request(report: Report) -> Finding:
    (request,) = [finding for finding in report.findings if finding.value_type == "api_endpoint"]
    return request


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(mode="json", exclude={"id", "created_at", "correlation_ids", "cluster_id"})


@pytest.mark.asyncio
async def test_base_url_puts_the_local_files_in_one_page(tmp_path: Path) -> None:
    definer, reader = _write(tmp_path)

    forward = await _run([definer, reader], _config(tmp_path, "forward"))
    backward = await _run([reader, definer], _config(tmp_path, "backward"))
    isolated = await _run([definer.parent], _config(tmp_path, "isolated", isolated=True))

    request = _request(forward)
    assert request.extracted_value == TEMPLATE
    assert request.evidence.file_url == reader.as_uri()
    resolution = request.metadata["url_resolution"]
    assert resolution["resolution"] == "location"
    assert request.metadata["request_reconstruction"]["url"] == resolution
    assert [(item["url"], item["basis"], item["condition"]) for item in resolution["absolute"]] == [
        ("https://example.com/nexus/service/extdirect", "user_base_url", "V1"),
    ]
    (reference,) = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert reference["location"]["asset_url"] == definer.as_uri()
    for other in (backward, isolated):
        assert _stable(_request(other)) == _stable(request)


@pytest.mark.asyncio
async def test_without_base_url_local_files_are_not_linked(tmp_path: Path) -> None:
    definer, reader = _write(tmp_path)
    config = _config(tmp_path, "no-base", base_url=None)

    report = await _run([definer, reader], config)

    request = _request(report)
    assert request.extracted_value == "${dynamic}"
    assert RESOLUTION_METADATA_KEY not in request.metadata
    checkpoint = await FindingStore(tmp_path / "cache" / "no-base").get_checkpoint()
    assert checkpoint is not None
    assert all(
        MEMBER_PATH_SUMMARY_KEY not in summary
        for summary in checkpoint.stage_state.get(MODULE_EXPORT_STATE_KEY, [])
    )


@pytest.mark.asyncio
async def test_local_resume_links_once(tmp_path: Path) -> None:
    definer, reader = _write(tmp_path)

    fresh = await _run([definer.parent], _config(tmp_path, "resume"))
    resumed = await _run([definer.parent], _config(tmp_path, "resume", resume=True))
    again = await _run([definer.parent], _config(tmp_path, "resume", resume=True))

    request = _request(fresh)
    assert request.extracted_value == TEMPLATE
    for report in (resumed, again):
        assert _stable(_request(report)) == _stable(request)
        assert len(report.findings) == len(fresh.findings)


VALUE_WRITE = 'window.APP_CLIENT_ID = "web-portal";\n'
VALUE_READ = 'fetch("/api/orders", {headers: {"X-Client-Id": window.APP_CLIENT_ID}});\n'


@pytest.mark.asyncio
async def test_header_values_link_across_local_files_of_the_base_url_page(tmp_path: Path) -> None:
    source = tmp_path / "app"
    source.mkdir()
    (source / "a.js").write_text(VALUE_WRITE, encoding="utf-8")
    (source / "b.js").write_text(VALUE_READ, encoding="utf-8")

    linked = await _run([source], _config(tmp_path, "values"))
    resumed = await _run([source], _config(tmp_path, "values", resume=True))
    unlinked = await _run([source], _config(tmp_path, "values-no-base", base_url=None))

    request = _request(linked)
    header = request.metadata["request_reconstruction"]["headers"][0]
    assert (header["value"], header["source"]) == ("web-portal", "member_path")
    (reference,) = request.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert (reference["target"], reference["location"]["asset_url"]) == ("header", (source / "a.js").as_uri())
    assert _stable(_request(resumed)) == _stable(request)
    other = _request(unlinked)
    assert other.metadata["request_reconstruction"]["headers"][0]["value"] == "{{window.APP_CLIENT_ID}}"
    assert RESOLUTION_METADATA_KEY not in other.metadata
