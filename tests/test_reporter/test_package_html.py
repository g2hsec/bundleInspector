"""Package HTML preserves the native islands without whole-report hydration."""

import sys
from pathlib import Path

import pytest

from bundleInspector.reporter import package_html, package_html_index, redaction
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Report
from bundleInspector.storage.report_package import AuthenticatedReportPackageV2
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_reporter.test_package_sarif import _snapshot
from tests.test_reporter.test_stored_output import _tree


def _temporary_indexes(tmp_path, monkeypatch):
    roots = []
    create = package_html_index.tempfile.mkdtemp

    def tracked(*args, **kwargs):
        kwargs["dir"] = tmp_path
        result = create(*args, **kwargs)
        roots.append(Path(result))
        return result

    monkeypatch.setattr(package_html_index.tempfile, "mkdtemp", tracked)
    return roots


@pytest.mark.parametrize("kind,locale", [("rich", "en"), ("rich", "ko"), ("source", "en"), ("empty", "en")])
async def test_html_is_exact_native_output_and_leaves_cache_unchanged(tmp_path, monkeypatch, kind, locale):
    cache, snapshot, decoded = await _snapshot(tmp_path, monkeypatch, kind=kind)
    expected = DashboardReporter(locale=locale, recordwise_redaction=True).generate(decoded)
    before = _tree(cache)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    actual = "".join(package_html.iter_package_html(snapshot, locale=locale))
    assert actual == expected
    assert (kind not in {"source", "empty"}) == (FAKE_STRIPE_LIVE in actual)
    assert _tree(cache) == before
    assert roots and all(not root.exists() for root in roots)


async def test_no_full_reconstruction_or_resanitization_and_early_close(tmp_path, monkeypatch):
    _, snapshot, decoded = await _snapshot(tmp_path, monkeypatch)
    expected = DashboardReporter(recordwise_redaction=True).generate(decoded)
    validate = Report.model_validate.__func__
    headers = []

    def header_only(cls, data, *args, **kwargs):
        assert all(data.get(kind, []) == [] for kind in ("assets", "findings", "correlations", "clusters"))
        headers.append(True)
        return validate(cls, data, *args, **kwargs)

    def forbidden(*_args, **_kwargs):
        pytest.fail("package HTML reconstructed whole arrays, sources or analysis")

    monkeypatch.setattr(Report, "model_validate", classmethod(header_only))
    monkeypatch.setattr(AuthenticatedReportPackageV2, "reconstruct_payload", forbidden)
    monkeypatch.setattr(redaction, "sanitize_report_copy", forbidden)
    monkeypatch.setattr(FindingStore, "__init__", forbidden)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    unraisable = []
    monkeypatch.setattr(sys, "unraisablehook", unraisable.append)
    unused = package_html.iter_package_html(snapshot)
    unused.close()
    assert roots == []
    assert "".join(package_html.iter_package_html(snapshot)) == expected
    assert headers == [True]
    chunks = package_html.iter_package_html(snapshot)
    assert next(chunks) == "<!DOCTYPE html>\n"
    assert any(root.exists() for root in roots)
    chunks.close()
    assert all(not root.exists() for root in roots)
    assert unraisable == []


async def test_stored_locale_inheritance_and_explicit_auto(tmp_path, monkeypatch):
    from tests.test_reporter.test_renderer_streaming import _report

    report = _report(1)
    report.config["output"] = {"locale": "ko-KR"}
    _, snapshot, decoded = await _snapshot(tmp_path, monkeypatch, report=report)
    for requested, expected in ((None, "ko"), ("auto", "auto")):
        actual = "".join(package_html.iter_package_html(snapshot, locale=requested))
        assert actual == DashboardReporter(locale=expected, recordwise_redaction=True).generate(decoded)


async def test_late_package_change_preserves_previous_atomic_output(tmp_path, monkeypatch):
    from bundleInspector.storage.atomic import atomic_publish_text_chunks

    _, snapshot, _ = await _snapshot(tmp_path, monkeypatch)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    output = tmp_path / "report.html"
    output.write_text("previous output", encoding="utf-8")
    chunks = package_html.iter_package_html(snapshot)
    first = next(chunks)
    page = next(path for path in snapshot.package._file_identities if str(path).endswith(".json"))
    path = snapshot.package._root / page
    path.write_bytes(path.read_bytes() + b" ")

    def changed():
        try:
            yield first
            yield from chunks
        finally:
            chunks.close()

    with pytest.raises(ValueError):
        atomic_publish_text_chunks(output, changed())
    assert output.read_text(encoding="utf-8") == "previous output"
    assert all(not root.exists() for root in roots)
