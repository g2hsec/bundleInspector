from __future__ import annotations

import string
import tracemalloc
import unicodedata
from typing import cast

import pytest

import bundleInspector.reporter.public_view as public_view_module
from bundleInspector.reporter.public_view import (
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    PublicProjectionBudgetExceeded,
    PublicProjectionLimits,
    PublicReportProjector,
    _replace_known_secrets,
    _SecretReplacementIndex,
    _SecretReplacements,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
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


def test_secret_work_and_projection_share_the_exact_byte_boundary() -> None:
    raw_secret = "lowercase-secret-123456"
    report = Report(
        id="report-secret-budget",
        job_id="job-secret-budget",
        findings=[_finding(0, secret=raw_secret)],
    )
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)
    unlimited = projector.prepare_report(report)
    secret_work_bytes = len(raw_secret.encode("utf-8")) + len(b"[MASKED]")
    combined_bytes = unlimited.estimated_bytes + secret_work_bytes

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


def test_secret_mask_byte_overflow_fails_before_trie_construction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_secret = "x"
    selected_mask = "*" * 100
    finding = _finding(0, secret=raw_secret)
    finding.masked_value = selected_mask
    report = Report(findings=[finding])
    trie_calls = 0

    class ForbiddenIndex:
        def __init__(self, _replacements: object):
            nonlocal trie_calls
            trie_calls += 1
            raise AssertionError("trie construction must not start")

    monkeypatch.setattr(public_view_module, "_SecretReplacementIndex", ForbiddenIndex)
    raw_bytes = len(raw_secret.encode("utf-8"))
    mask_bytes = len(selected_mask.encode("utf-8"))

    with pytest.raises(PublicProjectionBudgetExceeded, match="secret patterns"):
        PublicReportProjector(b"k" * 32).prepare_report(
            report,
            limits=_limits(
                max_secret_pattern_bytes=raw_bytes + mask_bytes - 1,
            ),
        )

    assert trie_calls == 0


def test_crossing_secret_intervals_never_leave_a_known_secret_suffix() -> None:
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
    assert long_secret not in rendered
    assert long_secret[1:] not in rendered
    assert crossing_value not in direct.model_dump_json()


def test_public_uri_redacts_unicode_secret_before_idna_canonicalization() -> None:
    secret = "pässwörd"
    idna_secret = secret.encode("idna").decode("ascii")
    secret_uri = f"https://{secret}.example/private/app.js"
    secret_finding = _finding(0, secret=secret)
    endpoint_finding = _finding(1)
    endpoint_finding.evidence.file_url = secret_uri
    endpoint_finding.evidence.original_file_url = secret_uri
    endpoint_finding.metadata = {"third_party_file": secret_uri}
    report = Report(
        id="report-uri-secret",
        job_id="job-uri-secret",
        seed_urls=[secret_uri],
        findings=[secret_finding, endpoint_finding],
        assets=[JSAsset(
            id="asset-uri-secret",
            url=secret_uri,
            content_hash="hash",
            size=0,
        )],
    )
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct_findings = projector.project(report, page_kind="findings", limit=10)
    direct_assets = projector.project(report, page_kind="assets", limit=10)
    prepared = projector.prepare_report(report, limits=_limits())
    bounded_findings = projector.project_prepared(
        prepared,
        page_kind="findings",
        limit=10,
    )
    bounded_assets = projector.project_prepared(
        prepared,
        page_kind="assets",
        limit=10,
    )
    encoded = "".join((
        direct_findings.model_dump_json(),
        direct_assets.model_dump_json(),
        bounded_findings.model_dump_json(),
        bounded_assets.model_dump_json(),
    ))

    assert direct_findings == bounded_findings
    assert direct_assets == bounded_assets
    assert secret not in encoded
    assert secret.lower() not in encoded.lower()
    assert idna_secret not in encoded.lower()
    projected_endpoint = next(
        finding for finding in direct_findings.findings if finding.category == "endpoint"
    )
    assert projected_endpoint.evidence.original_uri is not None
    assert projected_endpoint.third_party_file is not None
    assert direct_assets.assets[0].uri


def test_public_uri_preserves_nonsecret_internationalized_hostname() -> None:
    assert PublicReportProjector(b"k" * 32)._public_uri(
        "https://bücher.example/private/app.js"
    ) == "https://xn--bcher-kva.example/[resource]"


def test_public_uri_redacts_reversible_unicode_idna_and_ip_spellings() -> None:
    unicode_secret = "pässwörd"
    idna_secret = unicode_secret.encode("idna").decode("ascii")
    decomposed_secret = unicodedata.normalize("NFD", unicode_secret)
    canonical_secret = unicodedata.normalize("NFC", decomposed_secret)
    compatibility_secret = "ｐａｓｓ"
    compatibility_uri_form = unicodedata.normalize("NFKC", compatibility_secret)
    expanded_ip_secret = "2001:0db8:0000:0000:0000:0000:0000:0001"
    compressed_ip_secret = "2001:db8::1"
    seed_uri = f"https://{idna_secret}.example/private/seed.js"
    evidence_uri = f"https://{canonical_secret}.example/private/evidence.js"
    original_uri = f"https://[{expanded_ip_secret}]/private/original.js"
    third_party_uri = f"https://[{compressed_ip_secret}]/private/vendor.js"
    asset_uri = f"https://{compatibility_uri_form}.example/private/asset.js"
    secrets = (
        unicode_secret,
        decomposed_secret,
        compatibility_secret,
        expanded_ip_secret,
        compressed_ip_secret,
    )
    secret_findings = [_finding(index, secret=secret) for index, secret in enumerate(secrets)]
    endpoint = _finding(len(secret_findings))
    endpoint.evidence.file_url = evidence_uri
    endpoint.evidence.original_file_url = original_uri
    endpoint.metadata = {"third_party_file": third_party_uri}
    report = Report(
        id="report-equivalent-uri-secrets",
        job_id="job-equivalent-uri-secrets",
        seed_urls=[seed_uri],
        findings=[*secret_findings, endpoint],
        assets=[JSAsset(
            id="asset-equivalent-uri-secret",
            url=asset_uri,
            content_hash="hash",
            size=0,
        )],
    )
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct_findings = projector.project(report, page_kind="findings", limit=20)
    direct_assets = projector.project(report, page_kind="assets", limit=20)
    prepared = projector.prepare_report(report, limits=_limits())
    bounded_findings = projector.project_prepared(
        prepared,
        page_kind="findings",
        limit=20,
    )
    bounded_assets = projector.project_prepared(
        prepared,
        page_kind="assets",
        limit=20,
    )
    encoded = "".join((
        direct_findings.model_dump_json(),
        direct_assets.model_dump_json(),
        bounded_findings.model_dump_json(),
        bounded_assets.model_dump_json(),
    )).casefold()

    assert direct_findings == bounded_findings
    assert direct_assets == bounded_assets
    for reversible_form in (
        unicode_secret,
        idna_secret,
        decomposed_secret,
        canonical_secret,
        compatibility_secret,
        compatibility_uri_form,
        expanded_ip_secret,
        compressed_ip_secret,
    ):
        assert reversible_form.casefold() not in encoded


def test_public_uri_detects_secret_inside_an_already_punycode_label() -> None:
    secret = "päss"
    decoded_label = f"x{secret}y"
    encoded_label = decoded_label.encode("idna").decode("ascii")
    assert encoded_label == "xn--xpssy-hra"
    secret_finding = _finding(0, secret=secret)
    endpoint = _finding(1)
    endpoint.evidence.file_url = f"https://{encoded_label}.example/private/app.js"
    report = Report(findings=[secret_finding, endpoint])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=10)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=10,
    )
    encoded = direct.model_dump_json().casefold()

    assert direct == bounded
    assert secret.casefold() not in encoded
    assert decoded_label.casefold() not in encoded
    assert encoded_label not in encoded


def test_public_uri_redacts_secret_after_fqdn_trailing_dot_canonicalization() -> None:
    secret = "private-canary.example."
    canonical = secret.rstrip(".")
    secret_finding = _finding(0, secret=secret)
    endpoint = _finding(1)
    endpoint.evidence.file_url = f"https://{canonical}/private/app.js"
    report = Report(findings=[secret_finding, endpoint])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=10)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=10,
    )

    assert direct == bounded
    assert canonical not in direct.model_dump_json().casefold()


def test_public_uri_redacts_single_label_root_dot_without_nonhost_expansion() -> None:
    secret = "privatecanary."
    canonical = secret[:-1]
    secret_finding = _finding(0, secret=secret)
    endpoint = _finding(1)
    endpoint.evidence.file_url = f"https://{canonical}/private/app.js"
    report = Report(findings=[secret_finding, endpoint])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=10)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=10,
    )

    assert direct == bounded
    assert canonical not in direct.model_dump_json().casefold()
    assert "not a hostname" not in projector._secret_match_variants(
        "not a hostname."
    )


def test_rejected_secret_mask_semantic_variants_are_redacted() -> None:
    raw_secret = "TOP_SECRET_CREDENTIAL_123456789"
    unsafe_mask = raw_secret[:-1] + "X"
    finding = _finding(0, secret=raw_secret)
    finding.masked_value = unsafe_mask
    finding.title = unsafe_mask.casefold()
    report = Report(findings=[finding])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    candidates, _pattern_bytes = projector._secret_replacement_candidates(report)
    direct = projector.project(report, limit=1)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=1,
    )

    assert dict(candidates)[unsafe_mask.casefold()] == public_view_module.REDACTED
    assert direct == bounded
    assert direct.findings[0].title == public_view_module.REDACTED
    assert unsafe_mask.casefold() not in direct.model_dump_json().casefold()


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
    assert secret not in direct.model_dump_json()


def test_final_public_text_redaction_closes_sanitization_and_truncation_reconstruction() -> None:
    nul_secret = "abc"
    truncation_secret = ("a" * 300) + "..."
    nul_finding = _finding(0, secret=nul_secret)
    truncation_finding = _finding(1, secret=truncation_secret)
    replacement_source = _finding(2, secret="X")
    replacement_source.masked_value = "ABC"
    nul_endpoint = _finding(3)
    nul_endpoint.title = "a\x00bc"
    url_endpoint = _finding(4)
    url_endpoint.title = "https://X.test/a"
    truncation_endpoint = _finding(5)
    truncation_endpoint.title = ("a" * 300) + "X"
    report = Report(findings=[
        nul_finding,
        truncation_finding,
        replacement_source,
        nul_endpoint,
        url_endpoint,
        truncation_endpoint,
    ])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=20)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=20,
    )
    endpoint_titles = [
        finding.title
        for finding in direct.findings
        if finding.category == Category.ENDPOINT.value
    ]
    encoded = direct.model_dump_json().casefold()

    assert direct == bounded
    assert nul_secret not in endpoint_titles
    assert truncation_secret not in endpoint_titles
    assert "https://abc.test" not in encoded
    assert nul_secret not in encoded
    assert truncation_secret not in encoded


def test_final_public_uri_redaction_closes_truncation_reconstruction() -> None:
    source_uri = (
        "https://"
        + ("a" * 63)
        + "."
        + ("b" * 63)
        + ".example/private/vendor.js"
    )
    sanitized = public_view_module.sanitize_uri(source_uri, public=True)
    reconstructed_secret = sanitized[:100] + "..."
    assert len(sanitized) > 100
    secret_finding = _finding(0, secret=reconstructed_secret)
    endpoint = _finding(1)
    endpoint.metadata = {"third_party_file": source_uri}
    report = Report(findings=[secret_finding, endpoint])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=10)
    bounded = projector.project_prepared(
        projector.prepare_report(report, limits=_limits()),
        limit=10,
    )
    projected_endpoint = next(
        finding for finding in direct.findings if finding.category == Category.ENDPOINT.value
    )

    assert direct == bounded
    assert projected_endpoint.third_party_file != reconstructed_secret
    assert reconstructed_secret not in direct.model_dump_json()


def test_incompatible_existing_secret_mask_is_never_a_public_projection() -> None:
    raw_secret = "TOP_SECRET_CREDENTIAL_123456789"
    unsafe_mask = raw_secret[:-1] + "X"
    finding = _finding(0, secret=raw_secret)
    finding.masked_value = unsafe_mask
    finding.title = unsafe_mask
    report = Report(findings=[finding])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    candidates, _unbounded_pattern_bytes = projector._secret_replacement_candidates(report)
    bounded_candidates, pattern_bytes = projector._secret_replacement_candidates(
        report,
        limits=_limits(),
    )
    direct = projector.project(report, limit=1)
    prepared = projector.prepare_report(report, limits=_limits())
    bounded = projector.project_prepared(prepared, limit=1)
    candidate_map = dict(candidates)

    assert bounded_candidates == candidates
    assert candidate_map[raw_secret] == public_view_module.REDACTED
    assert candidate_map[unsafe_mask] == public_view_module.REDACTED
    assert pattern_bytes == sum(
        len(raw.encode("utf-8")) + len(mask.encode("utf-8"))
        for raw, mask in candidates
    )
    assert direct == bounded
    assert direct.findings[0].masked_value == public_view_module.REDACTED
    assert direct.findings[0].title == public_view_module.REDACTED
    assert raw_secret not in direct.model_dump_json()
    assert unsafe_mask not in direct.model_dump_json()


def test_semantic_secret_variants_share_exact_count_and_byte_budgets() -> None:
    secret = unicodedata.normalize("NFD", "pässwörd")
    finding = _finding(0, secret=secret)
    report = Report(findings=[finding])
    projector = PublicReportProjector(b"k" * 32)
    candidates, _unbounded_pattern_bytes = projector._secret_replacement_candidates(report)
    expected_pattern_bytes = sum(
        len(raw.encode("utf-8")) + len(mask.encode("utf-8"))
        for raw, mask in candidates
    )
    patterns = {raw for raw, _mask in candidates}
    expected_forms = {
        secret,
        unicodedata.normalize("NFC", secret),
        unicodedata.normalize("NFKC", secret),
        unicodedata.normalize("NFC", secret).encode("idna").decode("ascii"),
    }

    assert expected_forms <= patterns
    exact, exact_bytes = projector._secret_replacement_candidates(
        report,
        limits=_limits(
            max_secret_patterns=len(candidates),
            max_secret_pattern_bytes=expected_pattern_bytes,
        ),
    )
    assert exact == candidates
    assert exact_bytes == expected_pattern_bytes
    with pytest.raises(PublicProjectionBudgetExceeded, match="count budget"):
        projector._secret_replacement_candidates(
            report,
            limits=_limits(max_secret_patterns=len(candidates) - 1),
        )
    with pytest.raises(PublicProjectionBudgetExceeded, match="byte budget"):
        projector._secret_replacement_candidates(
            report,
            limits=_limits(max_secret_pattern_bytes=expected_pattern_bytes - 1),
        )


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


def test_secret_replacement_expansion_is_ceiling_bounded_before_join(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pattern = "x"
    selected_mask = "*" * 2_000
    repeated = pattern * 2_000
    finding = _finding(0, secret=pattern)
    finding.masked_value = selected_mask
    finding.title = repeated
    report = Report(findings=[finding])
    report.compute_summary()
    calls: list[tuple[bool, int | None, int]] = []
    original_replace = _SecretReplacementIndex.replace

    def probed_replace(
        self: _SecretReplacementIndex,
        value: str,
        *,
        max_output_length: int | None = None,
    ) -> str:
        result = original_replace(
            self,
            value,
            max_output_length=max_output_length,
        )
        calls.append((pattern in value, max_output_length, len(result)))
        return result

    monkeypatch.setattr(_SecretReplacementIndex, "replace", probed_replace)
    projector = PublicReportProjector(b"k" * 32)

    direct = projector.project(report, limit=1)
    prepared = projector.prepare_report(report, limits=_limits())
    bounded = projector.project_prepared(prepared, limit=1)

    assert direct == bounded
    assert direct.findings[0].title == public_view_module.REDACTED
    assert calls
    assert all(limit is not None for _matched, limit, _result_length in calls)
    assert all(
        result_length <= cast(int, limit)
        for matched, limit, result_length in calls
        if matched
    )
    assert _replace_known_secrets(
        repeated,
        ((pattern, selected_mask),),
        max_output_length=300,
    ) == public_view_module.REDACTED


def test_secret_pattern_count_budget_stops_at_the_crossing_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = Report(findings=[
        _finding(index, secret=f"secret-{index:03d}")
        for index in range(100)
    ])
    normalized_masks = 0
    trie_calls = 0
    original_normalize = PublicReportProjector._normalized_secret_mask

    def counted_normalize(masked: str) -> str:
        nonlocal normalized_masks
        normalized_masks += 1
        return original_normalize(masked)

    class ForbiddenIndex:
        def __init__(self, _replacements: object):
            nonlocal trie_calls
            trie_calls += 1
            raise AssertionError("trie construction must not start")

    monkeypatch.setattr(
        PublicReportProjector,
        "_normalized_secret_mask",
        counted_normalize,
    )
    monkeypatch.setattr(public_view_module, "_SecretReplacementIndex", ForbiddenIndex)

    with pytest.raises(PublicProjectionBudgetExceeded, match="count budget"):
        PublicReportProjector(b"k" * 32).prepare_report(
            report,
            limits=_limits(max_secret_patterns=1),
        )

    assert normalized_masks == 2
    assert trie_calls == 0


def test_direct_public_projection_enforces_default_exact_count_and_crossing() -> None:
    alphabet = "".join(
        character
        for character in string.ascii_lowercase + string.digits + string.punctuation
        if character not in {":", ".", "*", "~"}
    )
    assert len(alphabet) == 64
    patterns = [
        first + second
        for first in alphabet
        for second in alphabet
    ]
    findings = [_finding(index, secret=pattern) for index, pattern in enumerate(patterns)]
    for finding in findings:
        finding.masked_value = "*" * len(finding.extracted_value)
    projector = PublicReportProjector(b"k" * 32)

    exact = projector._secret_replacements(Report(findings=findings))

    assert isinstance(exact, _SecretReplacementIndex)
    assert len(exact._patterns) == 4_096
    with pytest.raises(PublicProjectionBudgetExceeded, match="count budget"):
        projector._secret_replacements(Report(findings=[
            *findings,
            _finding(4_096, secret="count-overflow"),
        ]))


def test_direct_public_projection_enforces_default_exact_bytes_and_crossing() -> None:
    raw = "1" * (8 * 1_024)
    exact_finding = _finding(0, secret=raw)
    exact_finding.masked_value = "*" * len(raw)
    projector = PublicReportProjector(b"k" * 32)

    assert isinstance(
        projector._secret_replacements(Report(findings=[exact_finding])),
        _SecretReplacementIndex,
    )
    crossing_raw = raw + "1"
    crossing = _finding(1, secret=crossing_raw)
    crossing.masked_value = "*" * len(crossing_raw)
    with pytest.raises(PublicProjectionBudgetExceeded, match="byte budget"):
        projector._secret_replacements(Report(findings=[crossing]))


def test_secret_pattern_byte_budget_stops_at_irreducible_crossing_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secrets = [f"s{index:03d}" for index in range(100)]
    report = Report(findings=[
        _finding(index, secret=secret)
        for index, secret in enumerate(secrets)
    ])
    for finding in report.findings:
        finding.masked_value = "*"
    normalized_masks = 0
    trie_calls = 0
    original_normalize = PublicReportProjector._normalized_secret_mask

    def counted_normalize(masked: str) -> str:
        nonlocal normalized_masks
        normalized_masks += 1
        return original_normalize(masked)

    class ForbiddenIndex:
        def __init__(self, _replacements: object):
            nonlocal trie_calls
            trie_calls += 1
            raise AssertionError("trie construction must not start")

    monkeypatch.setattr(
        PublicReportProjector,
        "_normalized_secret_mask",
        counted_normalize,
    )
    monkeypatch.setattr(public_view_module, "_SecretReplacementIndex", ForbiddenIndex)
    first_candidate_bytes = len(secrets[0].encode("utf-8")) + 1

    with pytest.raises(PublicProjectionBudgetExceeded, match="byte budget"):
        PublicReportProjector(b"k" * 32).prepare_report(
            report,
            limits=_limits(
                max_secret_pattern_bytes=first_candidate_bytes,
            ),
        )

    assert normalized_masks == 2
    assert trie_calls == 0


@pytest.mark.parametrize(("first_mask", "selected_mask"), [
    ("du************et", "****************"),
    ("[MASKED]", "***redacted***"),
])
def test_duplicate_secret_mask_replacement_uses_exact_final_byte_delta(
    first_mask: str,
    selected_mask: str,
) -> None:
    raw_secret = "duplicate-secret"
    first = _finding(0, secret=raw_secret)
    second = _finding(1, secret=raw_secret)
    first.masked_value = first_mask
    second.masked_value = selected_mask
    report = Report(findings=[first, second])
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)
    unlimited = projector.prepare_report(report)
    secret_work_bytes = (
        len(raw_secret.encode("utf-8"))
        + len(selected_mask.encode("utf-8"))
    )

    exact = projector.prepare_report(
        report,
        limits=_limits(
            max_bytes=unlimited.estimated_bytes + secret_work_bytes,
            max_secret_pattern_bytes=secret_work_bytes,
        ),
    )

    assert exact == unlimited
    replacements = projector._secret_replacements(report)
    assert not isinstance(replacements, tuple)
    assert replacements._masks == (selected_mask,)
    with pytest.raises(PublicProjectionBudgetExceeded, match="secret patterns"):
        projector.prepare_report(
            report,
            limits=_limits(
                max_secret_pattern_bytes=secret_work_bytes - 1,
            ),
        )


@pytest.mark.parametrize("budget_kind", ["count", "bytes"])
def test_secret_pattern_budgets_fail_before_trie_construction(
    monkeypatch: pytest.MonkeyPatch,
    budget_kind: str,
) -> None:
    secrets = ["lowercase-secret-one", "lowercase-secret-two"]
    report = Report(
        id="report-secret-preflight",
        job_id="job-secret-preflight",
        findings=[_finding(index, secret=secret) for index, secret in enumerate(secrets)],
    )
    report.compute_summary()
    trie_calls = 0

    class ForbiddenIndex:
        def __init__(self, _replacements: object):
            nonlocal trie_calls
            trie_calls += 1
            raise AssertionError("trie construction must not start")

    monkeypatch.setattr(public_view_module, "_SecretReplacementIndex", ForbiddenIndex)
    limits = (
        _limits(max_secret_patterns=1)
        if budget_kind == "count"
        else _limits(max_secret_pattern_bytes=len(secrets[0].encode("utf-8")) - 1)
    )

    with pytest.raises(PublicProjectionBudgetExceeded, match="secret patterns"):
        PublicReportProjector(b"k" * 32).prepare_report(report, limits=limits)

    assert trie_calls == 0


def test_oversized_secret_is_excluded_from_trie_without_public_exposure() -> None:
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
    assert page.findings[0].masked_value == "[MASKED]"
    assert page.findings[0].title == "[oversized-redacted]"


def test_oversized_mask_is_normalized_consistently_for_unlimited_and_bounded_paths() -> None:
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
    assert raw_secret not in serialized
    assert oversized_mask not in serialized
    assert page.findings[0].masked_value == public_view_module.REDACTED
    assert page.findings[0].title == f"Leaked {public_view_module.REDACTED}"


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
