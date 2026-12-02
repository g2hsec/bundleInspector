"""Native machine renderer reuse preserves bytes and customization boundaries."""

import json

import pytest

from bundleInspector.reporter import redaction
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.reporter.source_session import report_source_session
from tests.test_reporter.test_renderer_streaming import _report


@pytest.mark.parametrize("reporter_type,hook", [
    (JSONReporter, "_prepare_report"), (SARIFReporter, "_generate_tool"),
])
def test_completed_native_output_skips_projection_until_input_changes(monkeypatch, reporter_type, hook):
    report = _report()
    original = getattr(reporter_type, hook)
    calls = []

    def observed(self, *args, **kwargs):
        calls.append(True)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(reporter_type, hook, observed)
    reporter = reporter_type(secret_visible_chars=2, recordwise_redaction=True)
    expected = reporter.generate(report)
    calls.clear()
    with report_source_session():
        assert reporter.generate(report) == expected
        assert "".join(reporter.iter_generate(report)) == expected
        assert reporter_type(secret_visible_chars=2, recordwise_redaction=True).generate(report) == expected
        assert len(calls) == 1
        report.warnings.append("changed input")
        changed = reporter.generate(report)
        assert changed != expected and "changed input" in changed
        assert len(calls) == 2
    assert reporter.generate(report) == changed
    assert len(calls) == 3


def test_three_native_formats_share_sanitization_but_separate_output(monkeypatch):
    report = _report()
    reporters = [
        JSONReporter(secret_visible_chars=2, recordwise_redaction=True),
        SARIFReporter(secret_visible_chars=2, recordwise_redaction=True),
        DashboardReporter(secret_visible_chars=2, recordwise_redaction=True, locale="ko"),
    ]
    expected = [reporter.generate(report) for reporter in reporters]
    original = redaction._secret_replacements
    calls = []

    def observed(*args, **kwargs):
        calls.append(True)
        return original(*args, **kwargs)

    monkeypatch.setattr(redaction, "_secret_replacements", observed)
    with report_source_session():
        assert [reporter.generate(report) for reporter in reporters] == expected
        assert ["".join(reporter.iter_generate(report)) for reporter in reporters] == expected
        assert calls == [True]
        reporters[0].secret_visible_chars = 0
        changed = reporters[0].generate(report)
        assert changed == expected[0]
        assert calls == [True, True]
        reporters[0].indent = None
        compact = reporters[0].generate(report)
        assert compact != changed and json.loads(compact) == json.loads(changed)
        assert calls == [True, True]


@pytest.mark.parametrize("kind", ["json", "sarif"])
def test_instance_projection_customization_after_cache_hit_is_honored(kind):
    report = _report()
    reporter = JSONReporter() if kind == "json" else SARIFReporter()
    with report_source_session():
        original = reporter.generate(report)
        assert reporter.generate(report) == original
        if kind == "json":
            reporter._dump_full_report = lambda _report: {"custom": "instance"}
            assert json.loads(reporter.generate(report)) == {"custom": "instance"}
        else:
            reporter._severity_to_level = lambda _severity: "error"
            changed = json.loads(reporter.generate(report))
            results = changed["runs"][0]["results"]
            assert any(result["kind"] == "fail" for result in results)
            assert all(result["level"] == ("error" if result["kind"] == "fail" else "none")
                       for result in results)


@pytest.mark.parametrize("kind", ["json", "sarif"])
def test_class_full_projection_customization_is_not_skipped(monkeypatch, kind):
    report = _report()
    reporter = JSONReporter() if kind == "json" else SARIFReporter()
    with report_source_session():
        reporter.generate(report)
        if kind == "json":
            monkeypatch.setattr(JSONReporter, "_dump_full_report", lambda *_args: {"custom": "class"})
            assert json.loads(reporter.generate(report)) == {"custom": "class"}
        else:
            monkeypatch.setattr(SARIFReporter, "_generate_run", lambda *_args: {"custom": "class"})
            assert json.loads(reporter.generate(report))["runs"] == [{"custom": "class"}]


def test_sarif_downstream_class_hook_revision_invalidates_completed_output(monkeypatch):
    report = _report()
    reporter = SARIFReporter()
    with report_source_session():
        before = reporter.generate(report)
        monkeypatch.setattr(SARIFReporter, "_severity_to_level", lambda *_args: "error")
        after = reporter.generate(report)
        assert after != before
        results = json.loads(after)["runs"][0]["results"]
        assert any(result["kind"] == "fail" for result in results)
        assert all(result["level"] == ("error" if result["kind"] == "fail" else "none")
                   for result in results)
