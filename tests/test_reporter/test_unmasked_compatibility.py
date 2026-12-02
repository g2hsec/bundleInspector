"""Removed masking policies retain originals, while output and source bounds remain explicit."""

import json

import pytest

from bundleInspector.mcp_server.privileged.redact import (
    redact_scalar,
    redact_source_slice_bytes_result,
    strip_local_paths,
)
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.redaction import redact_text, redact_tree, sanitize_uri
from tests.test_reporter.test_unmasked_pipeline import _report


@pytest.mark.parametrize("value", [
    "https://user:pass@example.test/private?token=abc#session=xyz",
    "//example.test/path?api_key=abc&ordinary=yes",
    "file:///C:/Users/alice/private/source.js?token=abc",
    r"C:\Users\alice\private\source.js",
    "webpack:///private/source.js",
    "postgresql://user:password@db.example.test/project",
    'config["token"]="original-secret";',
    r'const token="\x41\x42\x43";',
    'const token="first"+"second";',
    "?token=%41%42%43&name=A+B",
    "<CREDENTIAL:authorization>",
    "ABCD********WXYZ",
    "[MASKED]",
    "token=한글🙂",
])
def test_legacy_text_and_uri_policies_preserve_every_original_spelling(value):
    replacements = ((value, "[MASKED]"), ("abc", "removed"))
    assert redact_text(value, replacements, public=True) == value
    assert sanitize_uri(value, public=True) == value
    assert strip_local_paths(value) == value
    assert redact_scalar(value, replacements, max_length=None) == value
    assert redact_tree({"password": value, value: [value]}, replacements, public=True) == {
        "password": value, value: [value],
    }


@pytest.mark.parametrize("max_bytes", [1, 2, 3, 4, 7, 10, 64])
def test_source_slice_byte_limit_preserves_a_valid_original_prefix(max_bytes):
    original = 'token="한글🙂abc";'
    data = original.encode()
    result = redact_source_slice_bytes_result(
        data, 0, len(data), (("abc", "[MASKED]"),), max_utf8_bytes=max_bytes,
        protected_intervals=((0, len(data)),),
    )
    assert len(result.text.encode()) <= max_bytes
    if len(data) <= max_bytes:
        assert result.text == original and result.truncated is False
    else:
        assert result.truncated is True
        prefix = result.text.rstrip(".")
        assert original.startswith(prefix)
        assert "\ufffd" not in result.text


@pytest.mark.parametrize("start,end,limit", [(-1, 2, 10), (3, 2, 10), (0, 5, 10), (0, 4, 0)])
def test_source_range_and_output_limits_still_reject_invalid_requests(start, end, limit):
    with pytest.raises(ValueError):
        redact_source_slice_bytes_result(b"data", start, end, (), max_utf8_bytes=limit)


@pytest.mark.parametrize("limit", [1, 2, 3, 4, 128, 2048])
def test_scalar_limit_includes_the_truncation_marker(limit):
    original = "credential-original-" * 200
    bounded = redact_scalar(original, ((original, "[MASKED]"),), max_length=limit)
    assert len(bounded) == limit
    assert original.startswith(bounded.rstrip("."))
    assert redact_scalar(original, (), max_length=len(original)) == original


def test_long_originals_keep_valid_public_and_privileged_dto_bounds():
    from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
    from bundleInspector.reporter.public_view import PublicReportProjector
    from tests.test_reporter.test_unmasked_pipeline import KEY, _endpoint

    report = _report()
    original = "original-credential-" * 250
    for finding in report.findings:
        finding.extracted_value = original
    endpoint = _endpoint(report)
    contract = endpoint.metadata["request_contract"]
    contract["headers"]["Authorization"] = original
    contract["url"] = "https://example.test/?token=" + original
    contract["body"]["raw_preview"] = original
    public = PublicReportProjector(KEY).project(report)
    assert all(f.extracted_value == original[:300] and f.value_truncated for f in public.findings)
    projector = PrivilegedAnalysisProjector(KEY)
    summary = projector.project_finding_summary(report, endpoint, (), scope=report.job_id)
    assert summary.extracted_value == original[:2048] and summary.value_truncated
    view = projector.request_contract(report, endpoint, raw_analysis_key=report.job_id)
    assert view is not None
    assert len(view.url_template) <= 2048
    assert len(view.headers[0].value) <= 2048
    assert view.body.raw_preview == original[:2048] and view.body.raw_preview_truncated


def test_original_secret_text_is_inert_in_both_dashboard_json_islands():
    report = _report()
    value = '</script><script>window.unmaskedInjection = true</script>&"'
    finding = report.findings[0]
    finding.extracted_value = value
    finding.evidence.snippet = value
    finding.metadata["matched_text"] = value
    rendered = DashboardReporter().generate(report)
    assert value not in rendered
    for identifier in ("bundleInspector-report-data", "bundleInspector-dashboard-model"):
        raw = rendered.split(f'<script id="{identifier}" type="application/json">', 1)[1].split("</script>", 1)[0]
        decoded = json.loads(raw)
        pending = [decoded]
        strings = []
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                strings.append(item)
            elif isinstance(item, dict):
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
        assert value in strings
    assert "&lt;script&gt;window.unmaskedInjection" in rendered


@pytest.mark.parametrize("request_site", [False, True])
def test_dashboard_custom_report_preserves_values_and_request_evidence_boundary(request_site):
    from bundleInspector.storage.models import Report
    from tests.test_reporter.test_unmasked_pipeline import SECRET, _endpoint

    class CustomReport(Report):
        pass

    report = CustomReport.model_validate(_report().model_dump())
    endpoint = _endpoint(report)
    if request_site:
        endpoint.value_type = "request_site_candidate"
    original = report.model_dump()
    rendered = DashboardReporter().generate(report)
    island = rendered.split('<script id="bundleInspector-report-data" type="application/json">', 1)[1].split('</script>', 1)[0]
    payload = json.loads(island)
    projected = next(f for f in payload['findings'] if f['id'] == endpoint.id)
    assert ('request_contract' in projected['metadata']) is (not request_site)
    assert SECRET in rendered
    assert report.model_dump() == original
