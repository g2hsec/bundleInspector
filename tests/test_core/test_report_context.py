from __future__ import annotations

import hashlib
import re

import pytest

import bundleInspector.core.report_context as report_context_module
from bundleInspector.core.report_context import (
    dashboard_analysis_ref,
    dashboard_finding_ref,
    dashboard_join_references,
)
from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_ANALYSIS_REF_RE = re.compile(r"dashboard-analysis-[0-9a-f]{32}\Z")
_FINDING_REF_RE = re.compile(r"dashboard-finding-[0-9a-f]{32}\Z")


def _finding(identifier: str) -> Finding:
    return Finding(
        id=identifier,
        rule_id="endpoint",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(file_url="https://example.test/app.js", file_hash="h", line=1),
        extracted_value="/api/items",
    )


def test_legacy_report_has_no_join_refs_and_read_is_side_effect_free() -> None:
    finding = _finding("finding-one")
    report = Report(id="report-one", job_id="job-one", findings=[finding])
    before = report.model_dump(mode="python")

    assert dashboard_analysis_ref(report) is None
    assert dashboard_finding_ref(report, finding) is None
    assert report.model_dump(mode="python") == before


def test_finalized_context_refs_are_csprng_labels_not_offline_id_hashes() -> None:
    finding = _finding("finding-one")
    report = Report(id="report-one", job_id="job-one", findings=[finding])
    finalize_report(report)

    analysis_ref = dashboard_analysis_ref(report)
    finding_ref = dashboard_finding_ref(report, finding)
    assert analysis_ref is not None and _ANALYSIS_REF_RE.fullmatch(analysis_ref)
    assert finding_ref is not None and _FINDING_REF_RE.fullmatch(finding_ref)

    old_analysis = hashlib.sha256(
        b"bundleinspector.dashboard-analysis-context.v1\0"
        + b"report-one\0job-one"
    ).hexdigest()[:32]
    old_finding = hashlib.sha256(
        b"bundleinspector.dashboard-finding-context.v1\0"
        + b"report-one\0job-one\0finding-one"
    ).hexdigest()[:32]
    assert analysis_ref != f"dashboard-analysis-{old_analysis}"
    assert finding_ref != f"dashboard-finding-{old_finding}"
    assert all(
        candidate not in analysis_ref + finding_ref
        for candidate in ("report-one", "job-one", "finding-one")
    )


def test_finalized_context_is_stable_across_deep_copy_and_hidden_from_ordinary_dump() -> None:
    report = Report(
        id="report-stable",
        job_id="job-stable",
        findings=[_finding("finding-stable")],
    )
    finalize_report(report)
    copied = report.model_copy(deep=True)
    analysis_ref = dashboard_analysis_ref(report)
    finding_ref = dashboard_finding_ref(report, report.findings[0])

    assert dashboard_analysis_ref(copied) == analysis_ref
    assert dashboard_finding_ref(copied, copied.findings[0]) == finding_ref
    ordinary = report.model_dump_json()
    assert analysis_ref is not None and analysis_ref not in ordinary
    assert finding_ref is not None and finding_ref not in ordinary
    assert "dashboard_join_context" not in ordinary


def test_identity_changes_invalidate_until_finalizer_rebinds() -> None:
    report = Report(
        id="report-before",
        job_id="job-before",
        findings=[_finding("finding-before")],
    )
    finalize_report(report)
    old_analysis = dashboard_analysis_ref(report)
    old_finding = dashboard_finding_ref(report, report.findings[0])

    report.id = "report-after"
    report.job_id = "job-after"
    report.findings[0].id = "finding-after"
    assert dashboard_analysis_ref(report) is None
    assert dashboard_finding_ref(report, report.findings[0]) is None

    finalize_report(report)
    assert dashboard_analysis_ref(report) not in (None, old_analysis)
    assert dashboard_finding_ref(report, report.findings[0]) not in (None, old_finding)


def test_finding_copied_to_another_report_is_rebound_without_cross_report_ref() -> None:
    source = Report(
        id="source-report",
        job_id="source-job",
        findings=[_finding("copied-finding")],
    )
    destination = Report(id="destination-report", job_id="destination-job")
    finalize_report(source)
    finalize_report(destination)
    source_ref = dashboard_finding_ref(source, source.findings[0])

    copied = source.findings[0].model_copy(deep=True)
    destination.findings.append(copied)
    assert dashboard_finding_ref(destination, copied) is None
    finalize_report(destination)

    destination_ref = dashboard_finding_ref(destination, copied)
    assert destination_ref is not None
    assert source_ref is not None and destination_ref != source_ref


def test_independently_finalized_reports_and_findings_have_unique_refs() -> None:
    reports = [
        Report(
            id=f"report-{index}",
            job_id=f"job-{index}",
            findings=[_finding(f"finding-{index}-a"), _finding(f"finding-{index}-b")],
        )
        for index in range(64)
    ]
    for report in reports:
        finalize_report(report)

    analysis_refs = [dashboard_analysis_ref(report) for report in reports]
    finding_refs = [
        dashboard_finding_ref(report, finding)
        for report in reports
        for finding in report.findings
    ]
    assert None not in analysis_refs and len(set(analysis_refs)) == len(analysis_refs)
    assert None not in finding_refs and len(set(finding_refs)) == len(finding_refs)


def test_internal_sanitizer_preserves_join_state_but_public_sanitizer_drops_it() -> None:
    report = Report(
        id="sanitize-report",
        job_id="sanitize-job",
        findings=[_finding("sanitize-finding")],
    )
    finalize_report(report)
    analysis_ref = dashboard_analysis_ref(report)
    finding_ref = dashboard_finding_ref(report, report.findings[0])

    internal = sanitize_report_copy(report)
    public = sanitize_report_copy(report, public=True)

    assert dashboard_analysis_ref(internal) == analysis_ref
    assert dashboard_finding_ref(internal, internal.findings[0]) == finding_ref
    assert dashboard_analysis_ref(public) is None
    assert dashboard_finding_ref(public, public.findings[0]) is None
    assert "dashboard_join_context" not in internal.model_dump_json()
    assert "dashboard_join_context" not in public.model_dump_json()


def test_join_randomness_is_excluded_from_semantic_report_material() -> None:
    base = Report(
        id="semantic-report",
        job_id="semantic-job",
        findings=[_finding("semantic-finding")],
    )
    first = base.model_copy(deep=True)
    second = base.model_copy(deep=True)

    finalize_report(first)
    finalize_report(second)

    assert dashboard_analysis_ref(first) != dashboard_analysis_ref(second)
    assert dashboard_finding_ref(first, first.findings[0]) != dashboard_finding_ref(
        second,
        second.findings[0],
    )
    assert first.model_dump(mode="json") == second.model_dump(mode="json")


def test_provisioning_retries_a_finding_ref_collision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    suffixes = iter(
        (
            "1" * 32,
            "2" * 32,
            "3" * 32,
            "3" * 32,
            "4" * 32,
        )
    )
    monkeypatch.setattr(
        report_context_module.secrets,
        "token_hex",
        lambda _length: next(suffixes),
    )
    report = Report(
        id="collision-report",
        job_id="collision-job",
        findings=[_finding("collision-a"), _finding("collision-b")],
    )

    finalize_report(report)

    assert dashboard_analysis_ref(report) == f"dashboard-analysis-{'2' * 32}"
    assert dashboard_finding_ref(
        report, report.findings[0]
    ) == f"dashboard-finding-{'3' * 32}"
    assert dashboard_finding_ref(
        report, report.findings[1]
    ) == f"dashboard-finding-{'4' * 32}"


def test_complete_join_snapshot_scans_the_finding_collection_once() -> None:
    class CountingFindings(list[Finding]):
        iterations = 0

        def __iter__(self):
            self.iterations += 1
            return super().__iter__()

    report = Report(
        id="linear-report",
        job_id="linear-job",
        findings=[_finding(f"linear-{index}") for index in range(512)],
    )
    finalize_report(report)
    counted = CountingFindings(report.findings)
    report.findings = counted

    snapshot = dashboard_join_references(report)

    assert snapshot is not None and len(snapshot.finding_refs) == 512
    assert counted.iterations == 1


def test_rebinding_retries_previous_and_occupied_refs_in_draw_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    suffixes = iter(("1", "2", "3", "4", "4", "3", "5"))
    draws: list[str] = []

    def token_hex(length: int) -> str:
        assert length == 16
        suffix = next(suffixes) * 32
        draws.append(suffix)
        return suffix

    monkeypatch.setattr(report_context_module.secrets, "token_hex", token_hex)
    report = Report(
        id="repair-report",
        job_id="repair-job",
        findings=[_finding("stable"), _finding("stale")],
    )
    assert report_context_module.provision_dashboard_join_context(report)
    report.findings[1].id = "rebound"
    findings = report.findings

    assert report_context_module.provision_dashboard_join_context(report)

    snapshot = dashboard_join_references(report)
    assert snapshot is not None
    assert snapshot.finding_refs == (
        f"dashboard-finding-{'3' * 32}",
        f"dashboard-finding-{'5' * 32}",
    )
    assert draws == [value * 32 for value in ("1", "2", "3", "4", "4", "3", "5")]
    assert report.findings is findings
    assert not report_context_module.provision_dashboard_join_context(report)
    assert len(draws) == 7


def test_provisioning_checks_occupied_refs_without_copying_or_iterating_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = Report(id="bounded-allocation-report", job_id="bounded-allocation-job")
    report_context_module.provision_dashboard_join_context(report)
    report.findings.extend(_finding(f"finding-{index}") for index in range(512))
    findings = report.findings

    class MembershipOnlySet:
        def __init__(self) -> None:
            self.values: set[str] = set()
            self.checks = 0
            self.additions = 0

        def __contains__(self, value: str) -> bool:
            self.checks += 1
            return value in self.values

        def add(self, value: str) -> None:
            self.additions += 1
            self.values.add(value)

        def __iter__(self):
            raise AssertionError("occupied references must not be copied or traversed")

    occupied_sets: list[MembershipOnlySet] = []

    def tracked_set(*iterables):
        assert not iterables, "occupied references must not be copied"
        occupied = MembershipOnlySet()
        occupied_sets.append(occupied)
        return occupied

    draws = 0

    def token_hex(length: int) -> str:
        nonlocal draws
        assert length == 16
        draws += 1
        return f"{draws:032x}"

    monkeypatch.setattr(report_context_module, "set", tracked_set, raising=False)
    monkeypatch.setattr(report_context_module.secrets, "token_hex", token_hex)

    assert report_context_module.provision_dashboard_join_context(report)
    assert not report_context_module.provision_dashboard_join_context(report)

    assert report.findings is findings
    assert draws == 512
    assert len(occupied_sets) == 2
    assert [(item.checks, item.additions) for item in occupied_sets] == [(512, 512)] * 2
    assert occupied_sets[0].values == occupied_sets[1].values
    assert len(occupied_sets[0].values) == 512


def test_unhashable_previous_reference_fails_before_random_draw(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = Report(id="malformed-report", findings=[_finding("malformed-finding")])
    report_context_module.provision_dashboard_join_context(report)
    finding = report.findings[0]
    assert finding.dashboard_join_context is not None
    malformed = finding.dashboard_join_context.model_copy(update={"finding_ref": []})
    finding.dashboard_join_context = malformed

    def unexpected_draw(_length: int) -> str:
        pytest.fail("an unhashable previous reference must fail before a random draw")

    monkeypatch.setattr(report_context_module.secrets, "token_hex", unexpected_draw)

    with pytest.raises(TypeError, match="unhashable"):
        report_context_module.provision_dashboard_join_context(report)
    assert finding.dashboard_join_context is malformed
