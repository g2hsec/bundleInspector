"""FIX-R4T3 item 1: `render` and `publish` of a stored report package at the native HTML and SARIF
index limits (an index record over `package_html_index.MAX_RECORD_BYTES`, an index file over
`MAX_INDEX_BYTES`).

At a limit the native package output is unchanged. Over it, the ordinary renderer writes the output
from the report of exactly the commit the package pins (the fallback of the scan's command output);
the output discloses the limit (`report_output_index_limit`) and the command warns on stderr.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import closing

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.core.completeness_semantics import NOTE_CODES, OUTPUT_INDEX_LIMIT_CODE
from bundleInspector.reporter import package_html_index, package_sarif, stored_output
from bundleInspector.reporter.command_output import (
    OutputIndexLimit,
    disclose_output_index_limit,
    output_index_limit_warning,
)
from bundleInspector.reporter.package_html import iter_package_html
from bundleInspector.reporter.package_output import load_stored_package, package_report_bounds
from bundleInspector.reporter.package_sarif import iter_package_sarif
from bundleInspector.storage.finding_store import read_authenticated_report_snapshot
from bundleInspector.storage.publication_attempt import publication_attempt_lease
from tests.test_cli.test_package_checkpoint_publication import _args as _publish_args
from tests.test_cli.test_package_checkpoint_publication import _seed as _seed_publication
from tests.test_cli.test_package_render import _seed as _seed_render
from tests.test_reporter.test_stored_output import _tree

_PAGE = 4096


def _render(cache, report, output, format, *extra):
    return CliRunner().invoke(cli.main, [
        "render", "--cache-dir", str(cache), "--job-id", report.job_id, "--report-id", report.id,
        "--format", format, "--output", str(output), *extra,
    ])


def _native_completes(cache, job_id, report_id, format):
    """Whether the native package producer writes the whole output under the current limits."""
    snapshot = asyncio.run(load_stored_package(cache, job_id, report_id))
    assert snapshot is not None
    producer = iter_package_sarif(snapshot) if format == "sarif" else iter_package_html(snapshot, locale="en")
    try:
        with closing(producer):
            for _chunk in producer:
                pass
    except (package_html_index.PackageHTMLIndexLimitError, package_sarif.PackageSARIFLimitError):
        return False
    return True


def _smallest(monkeypatch, module, name, low, high, completes, step=1):
    """The smallest value of `module.name` in [low, high] at which the native output completes."""
    assert completes()
    while low < high:
        middle = (low + high) // 2 // step * step
        if middle <= low:
            middle = low
        monkeypatch.setattr(module, name, middle)
        if completes():
            high = middle
        else:
            low = middle + step
    monkeypatch.setattr(module, name, high)
    assert completes()
    return high


def _record_limit(monkeypatch, cache, report):
    """The HTML record limit at which this package's dashboard just fits."""
    return _smallest(
        monkeypatch, package_html_index, "MAX_RECORD_BYTES", 1, package_html_index.MAX_RECORD_BYTES,
        lambda: _native_completes(cache, report.job_id, report.id, "html"),
    )


def _index_limit(monkeypatch, module, cache, report, format):
    """The index byte limit (whole pages) at which this package's output just fits."""
    return _smallest(
        monkeypatch, module, "MAX_INDEX_BYTES", _PAGE, 4096 * _PAGE,
        lambda: _native_completes(cache, report.job_id, report.id, format), step=_PAGE,
    )


def _fallback_expected(cache, report, format, limit, locale="en"):
    """The ordinary renderer's output of the stored commit, with the disclosed limit."""
    snapshot = asyncio.run(load_stored_package(cache, report.job_id, report.id))
    report_id, logical_size = package_report_bounds(snapshot)
    stored = asyncio.run(stored_output.load_stored_report(cache, report.job_id, report_id, max_bytes=logical_size))
    disclose_output_index_limit(stored.report, limit)
    config = cli.Config.model_validate({
        "performance": {"execution": "isolated"}, "output": {"format": format, "locale": locale},
    })
    return cli._build_reporter(config).generate(stored.report)


def _sarif_without_disclosure(text):
    document = json.loads(text)
    invocation = document["runs"][0]["invocations"][0]
    invocation["toolExecutionNotifications"] = [
        item for item in invocation["toolExecutionNotifications"]
        if OUTPUT_INDEX_LIMIT_CODE not in item["message"]["text"]
    ]
    invocation.pop("executionSuccessful")
    return document


def _disclosures(text):
    invocation = json.loads(text)["runs"][0]["invocations"][0]
    return [
        item["properties"]["details"] for item in invocation["toolExecutionNotifications"]
        if OUTPUT_INDEX_LIMIT_CODE in item["message"]["text"]
    ]


def test_the_disclosure_is_an_analysis_note():
    assert OUTPUT_INDEX_LIMIT_CODE in NOTE_CODES


def test_render_sarif_at_and_over_the_index_limit(tmp_path, monkeypatch):
    cache, report, expected, _directory = _seed_render(tmp_path, monkeypatch, "sarif")
    native = tmp_path / "native.sarif"
    assert _render(cache, report, native, "sarif", "--quiet").exit_code == 0
    assert native.read_text(encoding="utf-8") == expected
    limit_bytes = _index_limit(monkeypatch, package_sarif, cache, report, "sarif")
    before = _tree(cache)

    at_limit = tmp_path / "at.sarif"
    result = _render(cache, report, at_limit, "sarif", "--quiet")
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert at_limit.read_bytes() == native.read_bytes()

    monkeypatch.setattr(package_sarif, "MAX_INDEX_BYTES", limit_bytes - _PAGE)
    limit = OutputIndexLimit("sarif", "index_bytes", limit_bytes - _PAGE)
    over = tmp_path / "over.sarif"
    result = _render(cache, report, over, "sarif", "--quiet")
    assert result.exit_code == 0, result.output
    assert result.stderr == output_index_limit_warning(limit) + "\n"
    text = over.read_text(encoding="utf-8")
    assert text == _fallback_expected(cache, report, "sarif", limit)
    assert _disclosures(text) == [limit.details()]
    # Apart from the disclosure, the fallback writes what the native renderer writes.
    assert _sarif_without_disclosure(text) == _sarif_without_disclosure(native.read_text(encoding="utf-8"))
    assert _tree(cache) == before


@pytest.mark.parametrize("limit_kind", ["index_record_bytes", "index_bytes"])
def test_render_html_at_and_over_the_index_limits(tmp_path, monkeypatch, limit_kind):
    cache, report, expected, _directory = _seed_render(tmp_path, monkeypatch, "html")
    native = tmp_path / "native.html"
    assert _render(cache, report, native, "html", "--quiet").exit_code == 0
    assert native.read_text(encoding="utf-8") == expected
    if limit_kind == "index_record_bytes":
        limit_bytes = _record_limit(monkeypatch, cache, report)
        name, over_bytes = "MAX_RECORD_BYTES", limit_bytes - 1
    else:
        limit_bytes = _index_limit(monkeypatch, package_html_index, cache, report, "html")
        name, over_bytes = "MAX_INDEX_BYTES", limit_bytes - _PAGE
    before = _tree(cache)

    at_limit = tmp_path / "at.html"
    result = _render(cache, report, at_limit, "html", "--quiet")
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert at_limit.read_bytes() == native.read_bytes()

    monkeypatch.setattr(package_html_index, name, over_bytes)
    limit = OutputIndexLimit("html", limit_kind, over_bytes)
    over = tmp_path / "over.html"
    result = _render(cache, report, over, "html", "--quiet")
    assert result.exit_code == 0, result.output
    assert result.stderr == output_index_limit_warning(limit) + "\n"
    text = over.read_text(encoding="utf-8")
    assert text == _fallback_expected(cache, report, "html", limit)
    assert OUTPUT_INDEX_LIMIT_CODE in text and OUTPUT_INDEX_LIMIT_CODE not in native.read_text(encoding="utf-8")
    assert _tree(cache) == before


def test_render_json_has_no_index_and_never_falls_back(tmp_path, monkeypatch):
    cache, report, expected, _directory = _seed_render(tmp_path, monkeypatch, "json")
    monkeypatch.setattr(package_html_index, "MAX_RECORD_BYTES", 1)
    monkeypatch.setattr(package_html_index, "MAX_INDEX_BYTES", _PAGE)
    monkeypatch.setattr(package_sarif, "MAX_INDEX_BYTES", _PAGE)
    output = tmp_path / "package.json"
    result = _render(cache, report, output, "json", "--quiet")
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert output.read_text(encoding="utf-8") == expected


def test_render_fallback_refuses_a_different_commit(tmp_path, monkeypatch):
    """The fallback renders exactly the commit the package snapshot pinned; another commit fails
    closed and keeps the previous destination."""
    cache, report, _expected, _directory = _seed_render(tmp_path, monkeypatch, "sarif")
    monkeypatch.setattr(package_sarif, "MAX_INDEX_BYTES", _PAGE)
    native = stored_output.load_stored_report

    async def other_commit(*args, **kwargs):
        loaded = await native(*args, **kwargs)
        return stored_output.StoredReportSnapshot(loaded.report, loaded.report_revision, loaded.sequence + 1)

    monkeypatch.setattr(stored_output, "load_stored_report", other_commit)
    output = tmp_path / "previous.sarif"
    output.write_bytes(b"previous complete output")
    result = _render(cache, report, output, "sarif")
    assert result.exit_code == 1
    assert "Stored report rendering failed" in result.output
    assert output.read_bytes() == b"previous complete output"


def _publish(cache, report, output, format, *extra):
    return CliRunner().invoke(cli.main, [*_publish_args(cache, report, output, format), *extra])


def _attempt(cache, report):
    with publication_attempt_lease(cache, report.job_id, "local", "attempt-one", create=False) as lease:
        return lease.read()


@pytest.mark.parametrize("format", ["sarif", "html"])
def test_publish_at_and_over_the_index_limit(tmp_path, monkeypatch, format):
    cache, report, store = _seed_publication(tmp_path, monkeypatch)
    native = tmp_path / ("native." + format)
    result = _publish(cache, report, native, format)
    assert result.exit_code == 0, result.output
    record = _attempt(cache, report)
    assert record.phase == "committed" and record.output_state == "complete"
    assert read_authenticated_report_snapshot(store.base_path, record.report_id) is not None
    # The attempt's own commit: retries render exactly it (`--resume-attempt`).
    published = report.model_copy(update={"id": record.report_id})
    if format == "sarif":
        limit_bytes = _index_limit(monkeypatch, package_sarif, cache, published, "sarif")
        module, name, over_bytes, kind = package_sarif, "MAX_INDEX_BYTES", limit_bytes - _PAGE, "index_bytes"
    else:
        limit_bytes = _record_limit(monkeypatch, cache, published)
        module, name, over_bytes, kind = package_html_index, "MAX_RECORD_BYTES", limit_bytes - 1, "index_record_bytes"
    retry = ("--resume-attempt",)

    at_limit = tmp_path / ("at." + format)
    result = _publish(cache, report, at_limit, format, *retry)
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert at_limit.read_bytes() == native.read_bytes()

    monkeypatch.setattr(module, name, over_bytes)
    limit = OutputIndexLimit(format, kind, over_bytes)
    over = tmp_path / ("over." + format)
    result = _publish(cache, report, over, format, *retry)
    assert result.exit_code == 0, result.output
    assert result.stderr == output_index_limit_warning(limit) + "\n"
    text = over.read_text(encoding="utf-8")
    assert text == _fallback_expected(cache, published, format, limit)
    if format == "sarif":
        assert _disclosures(text) == [limit.details()]
        assert _sarif_without_disclosure(text) == _sarif_without_disclosure(native.read_text(encoding="utf-8"))
    else:
        assert OUTPUT_INDEX_LIMIT_CODE in text and OUTPUT_INDEX_LIMIT_CODE not in native.read_text(encoding="utf-8")
    record = _attempt(cache, report)
    assert record.phase == "committed" and record.output_state == "complete"
