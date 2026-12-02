from __future__ import annotations

import tracemalloc
from typing import cast

import pytest

import bundleInspector.reporter.public_view as public_view_module
from bundleInspector.reporter.public_view import (
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    PublicProjectionBudgetExceeded,
    PublicProjectionLimits,
    PublicReportProjector,
    _SecretReplacementIndex,
    _SecretReplacements,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)


def _finding(index: int, *, secret: str | None = None) -> Finding:
    return Finding(
        id=f"finding-{index}",
        rule_id="secret" if secret is not None else "endpoint",
        category=Category.SECRET if secret is not None else Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"Finding {index}",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="hash",
            line=index + 1,
        ),
        extracted_value=secret if secret is not None else f"/api/{index}",
        masked_value="[MASKED]" if secret is not None else None,
    )


def _report(count: int = 3) -> Report:
    report = Report(
        id="report-budget",
        job_id="job-budget",
        findings=[_finding(index) for index in range(count)],
    )
    report.compute_summary()
    return report


def _limits(
    *,
    max_items: int = 100,
    max_bytes: int = 10_000_000,
    max_secret_patterns: int = 100,
    max_secret_pattern_bytes: int = 1_000_000,
) -> PublicProjectionLimits:
    return PublicProjectionLimits(
        max_items=max_items,
        max_bytes=max_bytes,
        max_secret_patterns=max_secret_patterns,
        max_secret_pattern_bytes=max_secret_pattern_bytes,
    )


class _IntSubclass(int):
    pass


@pytest.mark.parametrize("field", [
    "max_items",
    "max_bytes",
    "max_secret_patterns",
    "max_secret_pattern_bytes",
])
@pytest.mark.parametrize("invalid", [True, 0, -1, 1.0, "1", _IntSubclass(1)])
def test_public_projection_limits_require_exact_positive_integers(
    field: str,
    invalid: object,
) -> None:
    values = {
        "max_items": 1,
        "max_bytes": 1,
        "max_secret_patterns": 1,
        "max_secret_pattern_bytes": 1,
    }
    values[field] = cast(int, invalid)

    with pytest.raises(ValueError, match="positive integers"):
        PublicProjectionLimits(**values)


def test_item_preflight_rejects_before_secret_header_or_row_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    projector = PublicReportProjector(b"k" * 32)
    calls = {"secret": 0, "header": 0, "row": 0}

    def secret_hook(*_args: object, **_kwargs: object) -> tuple[tuple[()], int]:
        calls["secret"] += 1
        return (), 0

    def header_hook(*_args: object, **_kwargs: object) -> dict[str, object]:
        calls["header"] += 1
        return {}

    def row_hook(*_args: object, **_kwargs: object) -> dict[str, object]:
        calls["row"] += 1
        return {}

    monkeypatch.setattr(projector, "_bounded_secret_replacements", secret_hook)
    monkeypatch.setattr(projector, "_header_payload", header_hook)
    monkeypatch.setattr(projector, "_finding_payload", row_hook)

    with pytest.raises(PublicProjectionBudgetExceeded, match="item budget"):
        projector.prepare_report(_report(2), limits=_limits(max_items=1))

    assert calls == {"secret": 0, "header": 0, "row": 0}


def test_projection_byte_crossing_stops_at_the_crossing_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _report(4)
    sizing_projector = PublicReportProjector(b"k" * 32)
    header_size = len(sizing_projector._payload_bytes(
        sizing_projector._header_payload(report, ()),
    ))
    first_row_size = len(sizing_projector._payload_bytes(
        sizing_projector._finding_payload(report, report.findings[0], ()),
    ))
    projector = PublicReportProjector(b"k" * 32)
    original = projector._finding_payload
    visited: list[str] = []

    def counted_row(
        source_report: Report,
        finding: Finding,
        replacements: _SecretReplacements = (),
    ) -> dict[str, object]:
        visited.append(finding.id)
        return original(source_report, finding, replacements)

    monkeypatch.setattr(projector, "_finding_payload", counted_row)

    with pytest.raises(PublicProjectionBudgetExceeded, match="byte budget"):
        projector.prepare_report(
            report,
            limits=_limits(max_bytes=header_size + first_row_size),
        )

    assert visited == ["finding-0", "finding-1"]


def test_projection_exact_retained_byte_boundary_accepts_and_one_less_rejects() -> None:
    report = _report(2)
    projector = PublicReportProjector(b"k" * 32)
    unlimited = projector.prepare_report(report)

    exact = projector.prepare_report(
        report,
        limits=_limits(max_bytes=unlimited.estimated_bytes),
    )

    assert exact == unlimited
    with pytest.raises(PublicProjectionBudgetExceeded, match="byte budget"):
        projector.prepare_report(
            report,
            limits=_limits(max_bytes=unlimited.estimated_bytes - 1),
        )


def test_original_values_share_the_exact_projection_byte_boundary() -> None:
    raw_secret = "lowercase-secret-123456"
    report = Report(
        id="report-secret-budget",
        job_id="job-secret-budget",
        findings=[_finding(0, secret=raw_secret)],
    )
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)
    unlimited = projector.prepare_report(report)
    combined_bytes = unlimited.estimated_bytes

    exact = projector.prepare_report(
        report,
        limits=_limits(max_bytes=combined_bytes),
    )

    assert exact == unlimited
    with pytest.raises(PublicProjectionBudgetExceeded, match="byte budget"):
        projector.prepare_report(
            report,
            limits=_limits(max_bytes=combined_bytes - 1),
        )




def test_overlapping_secret_values_remain_original() -> None:
    short_secret = "xa"
    long_secret = "abcdefghij" * 3
    crossing_value = "x" + long_secret
    short = _finding(0, secret=short_secret)
    long = _finding(1, secret=long_secret)
    short.masked_value = "MASK-SHORT"
    long.masked_value = "MASK-LONG"
    short.title = crossing_value
    report = Report(findings=[short, long])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=10)
    prepared = projector.prepare_report(report, limits=_limits())
    bounded = projector.project_prepared(prepared, limit=10)
    rendered = direct.findings[0].title

    assert direct == bounded
    assert long_secret in rendered
    assert rendered == crossing_value
    assert crossing_value in direct.model_dump_json()




def test_public_uri_preserves_nonsecret_internationalized_hostname() -> None:
    assert PublicReportProjector(b"k" * 32)._public_uri(
        "https://bücher.example/private/app.js"
    ) == "https://bücher.example/private/app.js"












def test_scoped_ipv6_secret_never_aborts_candidate_projection() -> None:
    secret = "fe80::1%eth0"
    finding = _finding(0, secret=secret)
    finding.title = f"Secret {secret}"
    report = Report(findings=[finding])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=1)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=1,
    )

    assert direct == bounded
    assert secret in direct.model_dump_json()










def test_interval_union_preserves_contained_adjacent_and_reconstruction_safety() -> None:
    contained = _SecretReplacementIndex((
        ("abcd", "MASK-LONG"),
        ("bc", "MASK-SHORT"),
    ))
    adjacent = _SecretReplacementIndex((
        ("left", "L"),
        ("right", "R"),
    ))
    reconstruction = _SecretReplacementIndex((
        ("ab", "MASK-AB"),
        ("X", "a"),
    ))
    unordered_suffix = _SecretReplacementIndex((
        ("bcd", "MASK-SHORT"),
        ("abcd", "MASK-LONG"),
    ))
    unordered_same_start = _SecretReplacementIndex((
        ("ab", "MASK-SHORT"),
        ("abcd", "MASK-LONG"),
    ))
    canonical = _SecretReplacementIndex(((public_view_module.REDACTED,) * 2,))

    assert contained.replace("zabcd", max_output_length=100) == "zMASK-LONG"
    assert adjacent.replace("leftright", max_output_length=100) == "LR"
    assert (
        reconstruction.replace("Xb", max_output_length=100)
        == reconstruction._fallback_mask
    )
    assert unordered_suffix.replace("abcd", max_output_length=100) == "MASK-LONG"
    assert unordered_same_start.replace(
        "abcd",
        max_output_length=100,
    ) == "MASK-LONG"
    assert canonical.replace(
        public_view_module.REDACTED,
        max_output_length=100,
    ) == canonical._fallback_mask


def test_secret_match_event_budget_accepts_exact_and_fails_closed_at_crossing() -> None:
    index = _SecretReplacementIndex((("aa", "[MASKED]"),))

    assert index.replace("a" * 4_097) == "[MASKED]"
    assert index.replace("a" * 4_098) == public_view_module.REDACTED


def test_dense_secret_matches_have_a_bounded_complete_redaction_fallback() -> None:
    index = _SecretReplacementIndex((("aa", "[MASKED]"),))
    value = "a" * (1_024 * 1_024)

    tracemalloc.start()
    try:
        result = index.replace(value)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result == public_view_module.REDACTED
    assert peak < 8 * 1_024 * 1_024
















def test_oversized_original_values_are_bounded_without_a_secret_matcher() -> None:
    raw_secret = "s" * (public_view_module._MAX_PUBLIC_SCALAR_INPUT + 1)
    finding = _finding(0, secret=raw_secret)
    finding.title = raw_secret
    report = Report(
        id="report-oversized-secret",
        job_id="job-oversized-secret",
        findings=[finding],
    )
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    assert projector._secret_replacements(report) == ()
    prepared = projector.prepare_report(
        report,
        limits=_limits(max_secret_patterns=1, max_secret_pattern_bytes=1),
    )
    page = projector.project_prepared(prepared, limit=1)
    serialized = page.model_dump_json()

    assert raw_secret not in serialized
    assert page.findings[0].extracted_value == raw_secret[:300]
    assert page.findings[0].value_truncated is True
    assert page.findings[0].title == raw_secret[:300] + "..."


def test_oversized_legacy_mask_is_ignored_in_direct_and_bounded_paths() -> None:
    raw_secret = "small-secret"
    oversized_mask = "m" * (public_view_module._MAX_PUBLIC_SCALAR_INPUT + 1)
    finding = _finding(0, secret=raw_secret)
    finding.masked_value = oversized_mask
    finding.title = f"Leaked {raw_secret}"
    report = Report(findings=[finding])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)
    unlimited = projector.prepare_report(report)
    normalized_work_bytes = len(raw_secret.encode("utf-8")) + len(
        public_view_module.REDACTED.encode("utf-8")
    )

    bounded = projector.prepare_report(
        report,
        limits=_limits(
            max_bytes=unlimited.estimated_bytes + normalized_work_bytes,
            max_secret_pattern_bytes=normalized_work_bytes,
        ),
    )
    page = projector.project_prepared(bounded, limit=1)
    direct = projector.project(report, limit=1)
    serialized = page.model_dump_json()

    assert bounded == unlimited
    assert page == direct
    assert raw_secret in serialized
    assert oversized_mask not in serialized
    assert page.findings[0].masked_value == raw_secret
    assert page.findings[0].title == f"Leaked {raw_secret}"


def test_unlimited_weight_formula_and_bounded_cursor_v2_are_unchanged() -> None:
    report = _report(3)
    projector = PublicReportProjector(b"k" * 32)
    replacements = projector._secret_replacements(report)
    header, encoded_header, findings, assets, correlations, clusters = (
        projector._projection_payloads(report, replacements)
    )
    unlimited = projector.prepare_report(report, principal_id="alice")
    context = projector._payload_bytes({
        "report_id": header["report_id"],
        "revision": unlimited.revision,
        "principal": unlimited.principal_binding,
    })
    expected_bytes = sum(map(len, (
        encoded_header,
        *findings,
        *assets,
        *correlations,
        *clusters,
        context,
    )))
    bounded = projector.prepare_report(
        report,
        principal_id="alice",
        limits=_limits(max_bytes=expected_bytes),
    )

    assert unlimited.estimated_bytes == expected_bytes
    assert bounded == unlimited
    assert isinstance(bounded._findings, tuple)
    first = projector.project_prepared(bounded, limit=1)
    direct = projector.project(report, principal_id="alice", limit=1)
    assert first == direct
    assert first.schema_version == PUBLIC_PROJECTION_SCHEMA_VERSION
    assert first.next_cursor is not None

    second = projector.project_prepared(bounded, limit=1, cursor=first.next_cursor)
    assert second.schema_version == PUBLIC_PROJECTION_SCHEMA_VERSION
    assert second.page_offset == 1
    assert second.page_count == 1
