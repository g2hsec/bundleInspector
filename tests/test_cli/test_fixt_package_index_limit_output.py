"""FIX-R4T2 item 2: the native HTML and SARIF command output build a disposable index with byte
limits (an 8 MiB index record, a 256 MiB index). Over them, the command output falls back to the
ordinary renderer before any byte has escaped, so the scan still writes its report. FIX-R4T3: that
output discloses the limit (`report_output_index_limit`) and the command warns on stderr."""

from __future__ import annotations

import pytest

import bundleInspector.cli as cli
from bundleInspector.reporter import package_html_index, package_sarif
from bundleInspector.reporter.command_output import (
    OutputIndexLimit,
    disclose_output_index_limit,
    output_index_limit_warning,
)
from tests.test_reporter.test_renderer_streaming import _report


def _config(kind):
    return cli.Config(performance={"execution": "isolated"}, output={"format": kind})


def _record_raises(monkeypatch, error_type, hits, label):
    native = error_type.__init__

    def init(self, *args, **kwargs):
        hits.append(label)
        native(self, *args, **kwargs)

    monkeypatch.setattr(error_type, "__init__", init)


def _limit_html_records(monkeypatch, hits):
    _record_raises(monkeypatch, package_html_index.PackageHTMLIndexLimitError, hits, "html")
    monkeypatch.setattr(package_html_index, "MAX_RECORD_BYTES", 512)


def _limit_sarif_index(monkeypatch, hits):
    _record_raises(monkeypatch, package_sarif.PackageSARIFLimitError, hits, "sarif")
    # Four pages hold the schema; the fingerprints of 300 findings need more.
    monkeypatch.setattr(package_sarif, "MAX_INDEX_BYTES", 5 * 4096)


@pytest.mark.parametrize("kind", ["html", "sarif"])
def test_an_index_over_its_limit_falls_back_to_the_ordinary_renderer(tmp_path, monkeypatch, capsys, kind):
    report = _report(300)
    config = _config(kind)
    reporter = cli._build_reporter(config)
    limit = (
        OutputIndexLimit("html", "index_record_bytes", 512) if kind == "html"
        else OutputIndexLimit("sarif", "index_bytes", 5 * 4096)
    )
    # FIX-R4T3: the ordinary renderer's output of the same report, which discloses the limit.
    disclosed = report.model_copy(deep=True)
    disclose_output_index_limit(disclosed, limit)
    expected = reporter.generate(cli._apply_output_filters(disclosed, config)).encode()
    hits: list[str] = []
    (_limit_html_records if kind == "html" else _limit_sarif_index)(monkeypatch, hits)

    output = tmp_path / f"report.{kind}"
    cli._publish_streaming_output(reporter, report, output, config)

    assert hits[:1] == [kind]
    assert output.read_bytes() == expected
    assert capsys.readouterr().err == output_index_limit_warning(limit) + "\n"


def test_an_index_within_its_limits_keeps_the_native_output(tmp_path, monkeypatch):
    report = _report(3)
    config = _config("sarif")
    reporter = cli._build_reporter(config)
    expected = reporter.generate(cli._apply_output_filters(report, config)).encode()
    natives: list[bool] = []
    native = package_sarif.iter_record_sarif

    def observed(source):
        natives.append(True)
        return native(source)

    monkeypatch.setattr(package_sarif, "iter_record_sarif", observed)
    output = tmp_path / "report.sarif"
    cli._publish_streaming_output(reporter, report, output, config)
    assert natives == [True]
    assert output.read_bytes() == expected
