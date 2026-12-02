"""Journal publication preserves authenticated report bytes without a raw list."""

import pytest

from bundleInspector.core.report_context import provision_dashboard_join_context
from bundleInspector.reporter.prepared_snapshot import _fingerprint
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.finding_store import FindingStore, supports_journal_report_storage
from bundleInspector.storage.report_record_spool import ReportRecordSpool
from tests.test_storage.test_report_streaming import _fixture


@pytest.mark.parametrize("kind", ["v1", "mixed"])
async def test_journal_publication_matches_existing_bytes_and_releases_raw_spools(
    tmp_path, monkeypatch, kind,
):
    report = _fixture(kind)
    provision_dashboard_join_context(report)
    original = _fingerprint(report)
    path = await FindingStore(tmp_path).store_report(report)
    expected = path.read_bytes()
    store = FindingStore(tmp_path, stream_reports=True)
    assert supports_journal_report_storage(store)
    findings = JournalFindings(await store.create_analysis_finding_journal(report.job_id))
    findings.extend(report.findings)
    header = report.model_copy(update={"findings": []})
    spools = []
    initialize = ReportRecordSpool.__init__

    def observe_spool(self, *args, **kwargs):
        initialize(self, *args, **kwargs)
        spools.append(self)

    def before_commit(_plan):
        assert header.findings == []
        assert len(spools) == 4
        assert all(spool.closed for spool in spools[:-1])
        assert not spools[-1].closed

    monkeypatch.setattr(ReportRecordSpool, "__init__", observe_spool)
    assert await store.store_journal_report(header, findings, precommit_check=before_commit) == path
    assert path.read_bytes() == expected
    assert _fingerprint(report) == original
    assert header.findings == []
    assert all(spool.closed for spool in spools)
    assert not list((tmp_path / "findings").iterdir())
