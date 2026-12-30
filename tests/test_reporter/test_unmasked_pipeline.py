"""Original literals survive analysis, persistence and every supported projection."""

from __future__ import annotations

import hashlib
import json

import pytest

from bundleInspector.config import AuthConfig, Config, RuleConfig, redact_config_secrets
from bundleInspector.core.security import mask_sensitive_value
from bundleInspector.mcp_server.contract.analysis import AnalysisKind
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.redact import redact_source_slice_bytes_result
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.poc import build_curl, build_fetch
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.redaction import (
    redact_text,
    redact_tree,
    sanitize_checkpoint_copy,
    sanitize_finding_copy,
    sanitize_report_copy,
    sanitize_uri,
)
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Category, JSAsset, PipelineCheckpoint, Report

SECRET = "unmasked-audit-canary-82Qv"
HEADER = "Bearer unmasked-header-canary-49"
QUERY = "unmasked-query-canary-29"
BODY = "unmasked-body-canary-71"
URL = f"https://api.example.test/request?token={QUERY}#original-fragment"
SOURCE = (
    f'const password="{SECRET}";\n'
    f'fetch({json.dumps(URL)},{{headers:{{Authorization:{json.dumps(HEADER)}}},'
    f'method:"POST",body:{json.dumps(BODY)}}});'
)
FILE_URL = "file:///C:/audit/private/user/app.js?key=original-source-key"
KEY = b"unmasked-test-key-32-bytes-long!!"


def _report(mask_secrets: bool = False) -> Report:
    parsed = parse_js(SOURCE)
    assert parsed.success and parsed.ast is not None
    digest = hashlib.sha256(SOURCE.encode()).hexdigest()
    context = AnalysisContext(FILE_URL, digest, SOURCE)
    engine = RuleEngine(RuleConfig(mask_secrets=mask_secrets))
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, FILE_URL, digest), context)
    asset = JSAsset(url=FILE_URL, content=SOURCE.encode(), content_hash=digest)
    report = Report(
        id="unmasked-report", job_id="unmasked-job", assets=[asset], findings=findings,
        config={"auth": {"headers": {"Authorization": HEADER}, "cookies": {"session": SECRET}}},
    )
    report.compute_summary()
    return report


def _endpoint(report: Report):
    return next(f for f in report.findings if f.value_type == "api_endpoint")


def _assert_original(report: Report) -> None:
    finding = _endpoint(report)
    contract = finding.metadata["request_contract"]
    assert finding.extracted_value == URL
    assert contract["headers"]["Authorization"] == HEADER
    assert contract["query_params"]["token"] == QUERY
    assert contract["body"]["raw_preview"] == BODY
    assert any(f.category is Category.SECRET and f.extracted_value == SECRET for f in report.findings)
    assert SECRET in finding.evidence.snippet
    assert finding.evidence.file_url == FILE_URL
    assert report.config["auth"]["headers"]["Authorization"] == HEADER


@pytest.mark.parametrize("legacy_mask", [False, True])
def test_analysis_and_isolated_projections_preserve_originals(legacy_mask):
    report = _report(legacy_mask)
    _assert_original(report)
    original = report.model_dump()
    # Old display masks must not override a still-available extracted value.
    for finding in report.findings:
        finding.masked_value = "[MASKED]"
    for recordwise in (False, True):
        projected = sanitize_report_copy(report, recordwise_redaction=recordwise)
        _assert_original(projected)
        assert all(f.masked_value != "[MASKED]" for f in projected.findings)
    single = sanitize_finding_copy(_endpoint(report))
    assert single.extracted_value == URL
    assert single.metadata["request_contract"]["body"]["raw_preview"] == BODY
    checkpoint = sanitize_checkpoint_copy(PipelineCheckpoint(job_id=report.job_id, findings=report.findings))
    assert _endpoint(Report(findings=checkpoint.findings)).extracted_value == URL
    assert all(f.masked_value == "[MASKED]" for f in report.findings)
    assert report.config == original["config"]


@pytest.mark.parametrize("legacy_mask", [False, True])
@pytest.mark.parametrize("recordwise", [False, True])
@pytest.mark.parametrize("reporter_type", [JSONReporter, DashboardReporter, SARIFReporter])
def test_reporters_keep_values_even_with_legacy_masking_enabled(legacy_mask, recordwise, reporter_type):
    report = _report()
    original = report.model_dump()
    reporter = reporter_type(mask_secrets=legacy_mask, recordwise_redaction=recordwise)
    text = reporter.generate(report)
    assert reporter.mask_secrets is False
    assert SECRET in text and QUERY in text and HEADER in text and BODY in text
    assert "original-source-key" in text
    assert "".join(reporter.iter_generate(report)) == text
    assert report.model_dump() == original
    if reporter_type is JSONReporter:
        _assert_original(Report.model_validate_json(text))
    elif reporter_type is DashboardReporter:
        for island in ("bundleInspector-report-data", "bundleInspector-dashboard-model"):
            payload = text.split(f'<script id="{island}" type="application/json">', 1)[1].split("</script>", 1)[0]
            value = json.loads(payload)
            assert SECRET in json.dumps(value)
            assert HEADER in json.dumps(value)


def test_legacy_scalar_tree_uri_and_configuration_apis_are_lossless():
    value = f'https://user:{SECRET}@example.test/p?token={QUERY}#access_token={SECRET}'
    assert mask_sensitive_value(SECRET) == SECRET
    assert sanitize_uri(value) == value
    assert redact_text(value, ((SECRET, "[MASKED]"),)) == value
    nested = {"Authorization": HEADER, "password": SECRET, SECRET: {"raw_preview": BODY}}
    assert redact_tree(nested, ((SECRET, "[MASKED]"),)) == nested
    config = {"auth": nested}
    copied = redact_config_secrets(config)
    assert copied == config and copied is not config and copied["auth"] is not config["auth"]
    assert RuleConfig().mask_secrets is False
    configured = Config(auth=AuthConfig(headers={"Authorization": HEADER}, cookies={"session": SECRET}))
    stored_config = configured.to_report_dict()
    assert stored_config == configured.to_dict()
    assert stored_config["auth"]["headers"]["Authorization"] == HEADER
    assert stored_config["auth"]["cookies"]["session"] == SECRET
    stored_config["auth"]["headers"].clear()
    assert configured.auth.headers == {"Authorization": HEADER}


def test_public_and_privileged_mcp_preserve_literals_and_credential_roles():
    report = _report()
    public = PublicReportProjector(KEY).project(report)
    assert public.schema_version == 6
    assert any(f.extracted_value == SECRET and f.masked_value == SECRET for f in public.findings)
    assert any(f.extracted_value == URL for f in public.findings)
    assert all(f.evidence.uri == FILE_URL for f in public.findings)
    projector = PrivilegedAnalysisProjector(KEY)
    secret = next(f for f in report.findings if f.category is Category.SECRET)
    summary = projector.project_finding_summary(report, secret, (), scope=report.job_id)
    assert summary.extracted_value == SECRET and not summary.value_truncated
    assert summary.schema_version == "mcp-ai-analysis-9"
    view = projector.request_contract(report, _endpoint(report), raw_analysis_key=report.job_id)
    assert view is not None and view.url_template == URL
    auth = next(field for field in view.headers if field.name == "Authorization")
    assert auth.value == HEADER and auth.credential_slot == "authorization"
    query = next(field for field in view.query_params if field.name == "token")
    assert query.value == QUERY and query.credential_slot == "token"
    assert view.body.raw_preview == BODY and not view.body.raw_preview_truncated


@pytest.mark.parametrize("offset", [0, 3, 10])
def test_source_slices_preserve_full_and_partial_secret_bytes(offset):
    raw = (SECRET + " 한글").encode()
    result = redact_source_slice_bytes_result(
        raw, offset, len(raw), ((SECRET, "[MASKED]"),),
        max_utf8_bytes=4096, protected_intervals=((0, len(raw)),),
    )
    assert result.text == raw[offset:].decode() and not result.truncated
    bounded = redact_source_slice_bytes_result(raw, 0, len(raw), (), max_utf8_bytes=10)
    assert bounded.truncated and len(bounded.text.encode()) <= 10


@pytest.mark.parametrize("mode", ["ordinary", "streamed", "journal"])
async def test_persistence_roundtrip_keeps_originals_and_needs_no_mask_proof(tmp_path, mode):
    report = _report()
    store = FindingStore(tmp_path, stream_reports=mode != "ordinary")
    if mode == "journal":
        findings = JournalFindings(await store.create_analysis_finding_journal(report.job_id))
        findings.extend(report.findings)
        await store.store_journal_report(report.model_copy(update={"findings": []}), findings)
    else:
        await store.store_report(report)
    stored = await store.get_report(report.id)
    assert stored is not None
    _assert_original(stored)
    assert stored.source_redaction_authority is None
    checkpoint = PipelineCheckpoint(job_id=report.job_id, findings=report.findings)
    await store.store_checkpoint(checkpoint)
    restored = await store.get_checkpoint()
    assert restored is not None
    assert _endpoint(Report(findings=restored.findings)).metadata["request_contract"]["body"]["raw_preview"] == BODY


def test_poc_preserves_known_body_and_quotes_original_url():
    contract = _endpoint(_report()).metadata["request_contract"]
    for value in (build_curl(contract), build_fetch(contract)):
        assert BODY in value and HEADER in value and QUERY in value
    quoted = dict(contract, url='https://example.test/"quoted"')
    # F02 §14.3: the contract's query parameters are appended to the quoted request URL.
    assert json.dumps(quoted["url"] + "?token=" + QUERY) in build_fetch(quoted)


async def test_authorized_source_service_returns_original_with_disclosure_budget():
    from tests.mcp_chaining.test_source_slice_service import (
        RAW_KEY,
        _ids,
        _projector,
        _service,
        _source_link,
    )
    from tests.mcp_chaining.test_source_slice_service import (
        SECRET as SERVICE_SECRET,
    )
    from tests.mcp_chaining.test_source_slice_service import (
        _report as service_report,
    )

    service = _service()
    analysis_id, finding_id = _ids()
    context = await service.get_finding_context(analysis_id, finding_id)
    anchor = _source_link(context).anchor
    assert anchor
    ref = _projector().analysis_ref(service_report(), analysis_kind=AnalysisKind.LOCAL, raw_analysis_key=RAW_KEY)
    plan = await service.plan_source_disclosure(
        analysis_id, candidates=(DisclosureCandidate(slice_anchor_id=anchor, before=1, after=1),),
        idempotency_key="unmasked-source", expected_analysis_revision=ref.analysis_revision,
    )
    item = plan.items[0]
    result = await service.get_source_slice(
        analysis_id, disclosure_plan_id=plan.plan_id, item_id=item.item_id,
        expected_analysis_revision=ref.analysis_revision,
    )
    assert SERVICE_SECRET in result.text
    assert result.disclosure_committed_bytes == result.byte_length == item.byte_length
    assert result.analysis_revision == plan.analysis_revision
    assert result.source_revision == plan.source_revision
