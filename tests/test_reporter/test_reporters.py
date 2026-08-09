"""Tests for reporter output sanitization and source-map aware locations.

Secret-like values in this module are fake samples used to verify masking and
must not be treated as live credentials.
"""

import hashlib
import json
import os
from pathlib import Path

import pytest

from bundleInspector.cli import _build_reporter
from bundleInspector.config import AuthConfig, Config, OutputConfig, OutputFormat, RuleConfig
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.redaction import sanitize_report_copy
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.reporter.wordlist_reporter import WordlistReporter
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)

# The `html` format renders the self-contained dashboard, whose meaning lives in two JSON islands
# (Island 1 = canonical redacted report; Island 2 = the precomputed view model the thin front end
# renders). The old document-markup assertions are migrated to assert those island data — the
# authoritative source the UI renders from — which is stronger and deterministic (no browser needed).
_REPORT_MARKER = '<script id="bundleInspector-report-data" type="application/json">'
_MODEL_MARKER = '<script id="bundleInspector-dashboard-model" type="application/json">'


def _island(html: str, marker: str) -> dict:
    """Parse an embedded JSON island (Island-1 escapes every '<' as \\u003c; json.loads restores it)."""
    return json.loads(html.split(marker, 1)[1].split("</script>", 1)[0])


def _finding_index(data: dict, title: str) -> int:
    for i, finding in enumerate(data["findings"]):
        if finding.get("title") == title:
            return i
    raise AssertionError(f"finding {title!r} not found in island 1")


def _released_terminal_report(*, reason: str) -> Report:
    return Report(
        id="released-terminal-report",
        job_id="released-terminal-job",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="PRIVATE_RELEASED_TERMINAL_CODE_6E2A",
                    stage="crawl",
                    message=(
                        "Crawl phase 'static' lost coverage because a request was "
                        "terminally rejected"
                    ),
                    affected_count=1,
                    details={"phase": "static", "reason": reason},
                )
            ],
        ),
    )


async def test_default_report_path_hashes_nonportable_ids_without_traversal(
    tmp_path: Path,
    monkeypatch,
) -> None:
    report = Report(id="../../escaped-report")
    expected_token = hashlib.sha256(report.id.encode("utf-8")).hexdigest()
    monkeypatch.chdir(tmp_path)

    output_path = await JSONReporter().write(report)

    assert output_path == Path(f"bundleInspector_report_{expected_token}.json")
    assert output_path.resolve().parent == tmp_path.resolve()
    assert output_path.is_file()
    assert not (tmp_path.parent / "escaped-report.json").exists()


async def test_default_report_path_hashes_case_aliases_and_windows_device_names(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    for identifier in ("Mixed-Case", "con", "nul.txt"):
        expected_token = hashlib.sha256(identifier.encode("utf-8")).hexdigest()
        assert len(expected_token) == 64
        output_path = await JSONReporter().write(Report(id=identifier))
        assert output_path.name == f"bundleInspector_report_{expected_token}.json"
        assert output_path.resolve().parent == tmp_path.resolve()


async def test_default_report_path_preserves_full_portable_id(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    output_path = await JSONReporter().write(Report(id="report-123456"))

    assert output_path == Path("bundleInspector_report_report-123456.json")
    assert not list(tmp_path.glob(".bundleinspector-lock-*"))
    assert not list(tmp_path.glob("*.tmp"))


async def test_default_report_paths_do_not_collide_on_a_shared_eight_character_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    first = Report(id="report-123456")
    second = Report(id="report-198765")
    assert first.id[:8] == second.id[:8]

    first_path = await JSONReporter().write(first)
    second_path = await JSONReporter().write(second)

    assert first_path != second_path
    assert json.loads(first_path.read_text(encoding="utf-8"))["id"] == first.id
    assert json.loads(second_path.read_text(encoding="utf-8"))["id"] == second.id


async def test_explicit_report_path_is_unchanged_for_nonportable_report_id(
    tmp_path: Path,
) -> None:
    explicit_path = tmp_path / "chosen" / "report.json"

    output_path = await JSONReporter().write(
        Report(id="../../nonportable"),
        output_path=explicit_path,
    )

    assert output_path == explicit_path
    assert explicit_path.is_file()


async def test_explicit_report_path_rejects_a_symbolic_link_destination(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("outside", encoding="utf-8")
    destination = tmp_path / "report.json"
    try:
        destination.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symbolic links are unavailable: {exc}")

    with pytest.raises(UnsafePathError):
        await JSONReporter().write(Report(id="safe-report"), output_path=destination)

    assert outside.read_text(encoding="utf-8") == "outside"


async def test_explicit_report_path_rejects_a_hard_link_destination(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("outside", encoding="utf-8")
    destination = tmp_path / "report.json"
    try:
        os.link(outside, destination)
    except OSError as exc:
        pytest.skip(f"hard links are unavailable: {exc}")

    with pytest.raises(UnsafePathError):
        await JSONReporter().write(Report(id="safe-report"), output_path=destination)

    assert outside.read_text(encoding="utf-8") == "outside"


def test_json_reporter_masks_secret_metadata_fields():
    """JSON reports should not leak raw secret values through metadata fields."""
    secret = "Bearer ABCDEFGHIJKLMNOPQRSTUVWX123456"
    finding = Finding(
        rule_id="custom-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="hash-secret",
            line=1,
            column=0,
            snippet='headers.Authorization = "Bearer ..."',
        ),
        extracted_value=secret,
        value_type="secret_value",
        metadata={
            "extracted_fields": {
                "secret_type": "bearer_token",
                "secret_value": secret,
            },
            "masked_fields": {
                "secret_value": "Bearer**************************3456",
            },
        },
    )
    finding.mask_value()
    report = Report(findings=[finding])

    data = json.loads(JSONReporter().generate(report))
    finding_data = data["findings"][0]

    assert finding_data["extracted_value"] == finding.masked_value
    assert finding_data["metadata"]["extracted_fields"]["secret_value"] == "***redacted***"
    assert finding_data["metadata"]["masked_fields"]["secret_value"] == "***redacted***"
    assert secret not in json.dumps(finding_data)


def test_zero_visible_chars_masks_entire_secret_in_all_reporters() -> None:
    secret = "ZERO_VISIBLE_SECRET_0123456789"
    finding = Finding(
        rule_id="zero-visible-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Zero visible secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="hash-zero-visible",
            line=1,
            column=0,
            snippet=f'const token = "{secret}";',
        ),
        extracted_value=secret,
        value_type="secret_value",
    )

    masked_finding = finding.model_copy(deep=True)
    assert masked_finding.mask_value(0) == "*" * len(secret)

    reporters = (
        JSONReporter(secret_visible_chars=0),
        DashboardReporter(secret_visible_chars=0),
        SARIFReporter(secret_visible_chars=0),
    )
    for reporter in reporters:
        report = Report(findings=[finding.model_copy(deep=True)])
        rendered = reporter.generate(report)
        assert secret not in rendered
        assert "*" * len(secret) in rendered


@pytest.mark.parametrize(
    "reporter",
    (
        JSONReporter(secret_visible_chars=2),
        DashboardReporter(secret_visible_chars=2),
        SARIFReporter(secret_visible_chars=2),
    ),
    ids=("json", "html", "sarif"),
)
def test_reporters_override_precomputed_mask_without_mutating_input(reporter) -> None:
    secret = "PREMASKED_REPORTER_SECRET_0123456789"
    finding = Finding(
        rule_id="pre-masked-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Pre-masked secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="hash-pre-masked",
            line=1,
            snippet=f'const token = "{secret}";',
        ),
        extracted_value=secret,
    )
    old_mask = finding.mask_value(4)
    expected = secret[:2] + "*" * (len(secret) - 4) + secret[-2:]
    report = Report(findings=[finding])
    before = report.model_dump(mode="python")

    rendered = reporter.generate(report)

    assert secret not in rendered
    assert expected in rendered
    assert old_mask not in rendered
    assert report.model_dump(mode="python") == before


@pytest.mark.parametrize(
    "reporter",
    (
        JSONReporter(mask_secrets=False),
        DashboardReporter(mask_secrets=False),
        SARIFReporter(mask_secrets=False),
    ),
    ids=("json", "html", "sarif"),
)
def test_mask_off_reporters_do_not_mutate_input(reporter) -> None:
    secret = "MASK_OFF_PRIVATE_SECRET_0123456789"
    finding = Finding(
        rule_id="mask-off-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Mask-off secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="h",
            line=1,
            snippet=f'const token = "{secret}";',
        ),
        extracted_value=secret,
    )
    report = Report(findings=[finding])
    before = report.model_dump(mode="python")

    reporter.generate(report)

    assert report.model_dump(mode="python") == before


@pytest.mark.parametrize(
    "reporter",
    (
        JSONReporter(mask_secrets=False),
        DashboardReporter(mask_secrets=False),
        SARIFReporter(mask_secrets=False),
    ),
    ids=("json", "html", "sarif"),
)
def test_mask_off_reporters_still_canonicalize_completeness_without_mutation(
    reporter,
) -> None:
    private_reason = "PRIVATE_RELEASED_TERMINAL_REASON_7A4C"
    report = _released_terminal_report(reason=private_reason)
    before = report.model_dump(mode="python")

    rendered = reporter.generate(report)

    assert "PRIVATE_RELEASED_TERMINAL_CODE_6E2A" not in rendered
    assert private_reason not in rendered
    assert "collector_telemetry" in rendered
    assert report.model_dump(mode="python") == before


@pytest.mark.parametrize(
    "reporter",
    (
        JSONReporter(),
        DashboardReporter(),
        SARIFReporter(),
    ),
    ids=("json", "html", "sarif"),
)
def test_mask_on_reporters_normalize_before_redaction_can_expand_legacy_reason(
    reporter,
) -> None:
    private_reason = ("Bearer x " * 30)[:160]
    assert len(private_reason) == 160
    report = _released_terminal_report(reason=private_reason)
    before = report.model_dump(mode="python")

    rendered = reporter.generate(report)

    assert "PRIVATE_RELEASED_TERMINAL_CODE_6E2A" not in rendered
    assert private_reason not in rendered
    assert "collector_telemetry" in rendered
    assert report.model_dump(mode="python") == before


@pytest.mark.asyncio
async def test_finding_store_normalizes_before_redaction_expands_legacy_reason(
    tmp_path: Path,
) -> None:
    private_reason = ("Bearer x " * 30)[:160]
    report = _released_terminal_report(reason=private_reason)
    before = report.model_dump(mode="python")
    store = FindingStore(tmp_path / report.job_id)

    report_path = await store.store_report(report)
    persisted = await store.get_report(report.id)

    assert persisted is not None
    serialized = report_path.read_text(encoding="utf-8")
    assert "PRIVATE_RELEASED_TERMINAL_CODE_6E2A" not in serialized
    assert private_reason not in serialized
    assert [issue.code for issue in persisted.completeness.issues] == [
        "collector_telemetry"
    ]
    assert persisted.completeness.issues[0].details == {
        "phase": "static",
        "failure_count": 1,
        "status_codes": [],
    }
    assert report.model_dump(mode="python") == before


@pytest.mark.parametrize(
    "reporter",
    (
        JSONReporter(secret_visible_chars=0),
        DashboardReporter(secret_visible_chars=0),
        SARIFReporter(secret_visible_chars=0),
    ),
    ids=("json", "html", "sarif"),
)
def test_zero_visible_chars_fully_masks_custom_rule_metadata(reporter) -> None:
    secret = "LEAKPX_PRIVATE_SECRET_9X7Q"
    explicit_mask = "LEAKPX" + "*" * (len(secret) - 10) + "9X7Q"
    finding = Finding(
        rule_id="metadata-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Metadata secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="h",
            line=1,
            snippet=f'const token = "{secret}";',
        ),
        extracted_value=secret,
        metadata={
            "extracted_fields": {"secret_value": secret},
            "masked_fields": {"secret_value": explicit_mask},
        },
    )
    finding.mask_value(4)

    rendered = reporter.generate(Report(findings=[finding]))

    assert secret not in rendered
    assert explicit_mask not in rendered
    assert "LEAKPX" not in rendered
    assert "9X7Q" not in rendered
    assert "*" * len(secret) in rendered


def test_storage_sanitization_preserves_existing_mask_by_default() -> None:
    secret = "STORAGE_ZERO_VISIBLE_SECRET_012345"
    finding = Finding(
        rule_id="stored-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Stored secret",
        evidence=Evidence(file_url="file:///bundle.js", file_hash="h", line=1),
        extracted_value=secret,
    )
    stored_mask = finding.mask_value(0)

    sanitized = sanitize_report_copy(Report(findings=[finding]))

    assert sanitized.findings[0].extracted_value == stored_mask
    assert sanitized.findings[0].masked_value == stored_mask


def test_storage_sanitization_preserves_only_complete_existing_mask_values() -> None:
    secret = "STORAGE_EXACT_MASK_SECRET_0123456789"
    prefix_canary = "RAW_PREFIX_CANARY_7f9a_"
    suffix_canary = "_RAW_SUFFIX_CANARY_7f9a"
    ordinary = "BI_ORDINARY_VALUE_7f9a"
    secret_finding = Finding(
        rule_id="stored-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Stored secret",
        evidence=Evidence(file_url="file:///bundle.js", file_hash="h", line=1),
        extracted_value=secret,
    )
    stored_mask = secret_finding.mask_value(4)
    endpoint_finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="h",
            line=2,
            snippet=(
                f'token="{stored_mask}"; '
                f'accessToken="{stored_mask}{suffix_canary}"; '
                f"refresh_token={prefix_canary}{stored_mask}; "
                f'paginationToken="{ordinary}";'
            ),
        ),
        extracted_value="/api/login",
    )

    sanitized = sanitize_report_copy(
        Report(findings=[secret_finding, endpoint_finding])
    )
    sanitized_again = sanitize_report_copy(sanitized)
    snippet = sanitized.findings[1].evidence.snippet

    assert f'token="{stored_mask}"' in snippet
    assert snippet.count("***redacted***") == 2
    assert prefix_canary not in snippet
    assert suffix_canary not in snippet
    assert f'paginationToken="{ordinary}"' in snippet
    assert sanitized_again.findings[1].evidence.snippet == snippet
    assert sanitized_again.findings[0].extracted_value == stored_mask


def test_storage_sanitization_masks_semantic_credentials_but_keeps_ordinary_body_values() -> None:
    credential = "BI_CANARY_BODY_SECRET_7f9a2d91"
    ordinary = "BI_ORDINARY_BODY_VALUE_7f9a2d91"
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="h",
            line=1,
            snippet=(
                f'fetch("/api/login",{{body:"token={credential}&note={ordinary}"}});'
            ),
        ),
        extracted_value="/api/login",
    )

    sanitized = sanitize_report_copy(Report(findings=[finding]))
    snippet = sanitized.findings[0].evidence.snippet
    assert credential not in snippet
    assert "token=***redacted***" in snippet
    assert ordinary in snippet


def test_semantic_token_credentials_cover_variants_without_redacting_token_vocabulary() -> None:
    credential = "BI_SEMANTIC_TOKEN_CANARY_4d2c8f19"
    ordinary = "BI_ORDINARY_TOKEN_VALUE_4d2c8f19"
    snippet = (
        f'access_token="{credential}"; '
        f"refreshToken='{credential}'; "
        f'csrf-token="{credential}"; '
        f'xsrfToken="{credential}"; '
        f"idToken={credential}; "
        f'auth_token="{credential}"; '
        f'oauth-token="{credential}"; '
        f'bearerToken="{credential}"; '
        f'sessionToken="{credential}"; '
        f'paginationToken="{ordinary}"; '
        f'pageToken="{ordinary}"; '
        f'continuationToken="{ordinary}"; '
        f'token_count="{ordinary}"; '
        f'tokenizer="{ordinary}"; '
        f'note="{ordinary}";'
    )
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="h",
            line=1,
            snippet=snippet,
        ),
        extracted_value="/api/login",
    )

    sanitized = sanitize_report_copy(Report(findings=[finding]))
    rendered = sanitized.findings[0].evidence.snippet

    assert credential not in rendered
    assert rendered.count("***redacted***") == 9
    assert f'paginationToken="{ordinary}"' in rendered
    assert f'pageToken="{ordinary}"' in rendered
    assert f'continuationToken="{ordinary}"' in rendered
    assert f'token_count="{ordinary}"' in rendered
    assert f'tokenizer="{ordinary}"' in rendered
    assert f'note="{ordinary}"' in rendered

    public = sanitize_report_copy(Report(findings=[finding]), public=True)
    public_rendered = public.findings[0].evidence.snippet
    assert credential not in public_rendered
    assert f'paginationToken="{ordinary}"' in public_rendered
    assert f'pageToken="{ordinary}"' in public_rendered
    assert f'continuationToken="{ordinary}"' in public_rendered


def test_json_reporter_honors_non_default_visible_chars() -> None:
    secret = "CONFIGURED_VISIBLE_SECRET_0123456789"
    finding = Finding(
        rule_id="configured-visible-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Configured visible secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="hash-configured-visible",
            line=1,
            column=0,
            snippet=f'const token = "{secret}";',
        ),
        extracted_value=secret,
        value_type="secret_value",
    )

    rendered = json.loads(
        JSONReporter(secret_visible_chars=2).generate(Report(findings=[finding]))
    )

    assert rendered["findings"][0]["extracted_value"] == (
        secret[:2] + "*" * (len(secret) - 4) + secret[-2:]
    )
    assert secret not in json.dumps(rendered)


def test_dashboard_honors_non_default_visible_chars() -> None:
    secret = "HTML_VISIBLE_SECRET_0123456789"
    finding = Finding(
        rule_id="html-visible-secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="HTML configured visible secret",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="hash-html-visible",
            line=1,
            column=0,
            snippet=f'const token = "{secret}";',
        ),
        extracted_value=secret,
        value_type="secret_value",
    )
    expected = secret[:2] + "*" * (len(secret) - 4) + secret[-2:]

    rendered = DashboardReporter(secret_visible_chars=2).generate(
        Report(findings=[finding])
    )

    assert expected in rendered
    assert secret not in rendered


def test_cli_json_reporter_receives_secret_visible_chars() -> None:
    reporter = _build_reporter(
        Config(
            output=OutputConfig(format=OutputFormat.JSON),
            rules=RuleConfig(secret_visible_chars=0),
        )
    )

    assert isinstance(reporter, JSONReporter)
    assert reporter.secret_visible_chars == 0


@pytest.mark.parametrize(
    "cookies",
    (
        {"bad\rname": "value"},
        {"session": "bad\nvalue"},
        {"session": "bad\x00value"},
    ),
)
def test_auth_config_rejects_cookie_control_characters(cookies: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="Invalid characters in cookie"):
        AuthConfig(cookies=cookies)


@pytest.mark.parametrize("cookies", ({"": "value"}, {"   ": "value"}))
def test_auth_config_rejects_empty_cookie_names(cookies: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="Empty cookie name"):
        AuthConfig(cookies=cookies)


def test_auth_config_invalid_assignment_rolls_back_every_auth_field() -> None:
    auth = AuthConfig(
        cookies={"session": "valid"},
        headers={"X-Test": "valid"},
        bearer_token="valid-token",
        basic_auth=("valid-user", "valid-password"),
    )
    invalid_assignments = (
        ("cookies", {"bad\nname": "value"}),
        ("headers", {"X-Test": "bad\rvalue"}),
        ("bearer_token", "bad\x00token"),
        ("basic_auth", ("valid-user", "bad\npassword")),
    )

    for field_name, invalid_value in invalid_assignments:
        before = auth.model_dump(mode="python")
        with pytest.raises(ValueError):
            setattr(auth, field_name, invalid_value)
        assert auth.model_dump(mode="python") == before


def test_auth_config_revalidates_in_place_mapping_mutation_before_transport() -> None:
    cookie_auth = AuthConfig(cookies={"session": "valid"})
    cookie_auth.cookies["bad\nname"] = "value"
    with pytest.raises(ValueError, match="Invalid characters in cookie"):
        cookie_auth.get_auth_headers()

    header_auth = AuthConfig(headers={"X-Test": "valid"})
    header_auth.headers["X-Test"] = "bad\rvalue"
    with pytest.raises(ValueError, match="Invalid characters in header"):
        header_auth.get_auth_headers()

    valid_auth = AuthConfig()
    valid_auth.cookies["session"] = "valid"
    valid_auth.headers["X-Test"] = "valid"
    assert valid_auth.get_auth_headers() == {"X-Test": "valid"}


def test_sarif_reporter_prefers_original_source_location():
    """SARIF should emit original source-map-backed locations when available."""
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/static/app.js",
            file_hash="hash-endpoint",
            line=40,
            column=2,
            snippet='fetch("/api/users")',
            snippet_lines=(39, 41),
            original_file_url="src/app.ts",
            original_line=12,
            original_column=4,
        ),
        extracted_value="/api/users",
        metadata={
            "original_snippet": 'const endpoint = "/api/users";',
            "original_snippet_lines": [11, 13],
        },
    )
    report = Report(findings=[finding])

    sarif = json.loads(SARIFReporter().generate(report))
    result = sarif["runs"][0]["results"][0]
    location = result["locations"][0]["physicalLocation"]
    related = result["relatedLocations"][0]["physicalLocation"]

    assert location["artifactLocation"]["uri"] == "src/app.ts"
    assert location["region"]["startLine"] == 12
    assert location["region"]["startColumn"] == 5
    assert location["region"]["snippet"]["text"] == 'const endpoint = "/api/users";'
    assert related["artifactLocation"]["uri"] == "https://example.com/static/app.js"


def test_sarif_reporter_ignores_non_positive_original_lines():
    """SARIF should fall back to the finding line when original source lines are invalid."""
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/static/app.js",
            file_hash="hash-endpoint",
            line=40,
            column=2,
            snippet='fetch("/api/users")',
            snippet_lines=(0, 0),
            original_file_url="src/app.ts",
            original_line=-1,
            original_column=4,
        ),
        extracted_value="/api/users",
        metadata={
            "original_snippet": 'const endpoint = "/api/users";',
            "original_snippet_lines": [0, 0],
        },
    )
    report = Report(findings=[finding])

    sarif = json.loads(SARIFReporter().generate(report))
    result = sarif["runs"][0]["results"][0]
    location = result["locations"][0]["physicalLocation"]
    flow_location = result["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]["physicalLocation"]

    assert location["region"]["startLine"] == 40
    assert flow_location["region"]["startLine"] == 40


@pytest.mark.parametrize("reverse_assets", [False, True])
def test_sarif_artifact_indexes_bind_exact_same_url_content_variant(
    reverse_assets: bool,
) -> None:
    file_url = "https://example.com/static/app.js"
    assets = [
        JSAsset(url=file_url, content_hash="body-a", size=10),
        JSAsset(url=file_url, content_hash="body-b", size=20),
    ]
    if reverse_assets:
        assets.reverse()

    def finding(
        finding_id: str,
        file_hash: str,
        *,
        original: bool = False,
    ) -> Finding:
        return Finding(
            id=finding_id,
            rule_id="endpoint-detector",
            category=Category.ENDPOINT,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=finding_id,
            evidence=Evidence(
                file_url=file_url,
                file_hash=file_hash,
                line=10,
                original_file_url="src/app.ts" if original else None,
                original_line=3 if original else None,
            ),
            extracted_value=f"/api/{finding_id}",
        )

    report = Report(
        assets=assets,
        findings=[
            finding("matched-primary", "body-b"),
            finding("matched-related", "body-b", original=True),
            finding("missing-primary", "missing-body"),
            finding("missing-related", "missing-body", original=True),
        ],
    )

    run = json.loads(SARIFReporter(mask_secrets=False).generate(report))["runs"][0]
    results = {result["message"]["text"]: result for result in run["results"]}
    expected_index = next(
        index
        for index, artifact in enumerate(run["artifacts"])
        if artifact["hashes"]["sha-256"] == "body-b"
    )

    matched_primary = results["matched-primary"]["locations"][0]["physicalLocation"]
    matched_related = results["matched-related"]["relatedLocations"][0]["physicalLocation"]
    missing_primary = results["missing-primary"]["locations"][0]["physicalLocation"]
    missing_related = results["missing-related"]["relatedLocations"][0]["physicalLocation"]

    assert matched_primary["artifactLocation"]["index"] == expected_index
    assert matched_related["artifactLocation"]["index"] == expected_index
    assert "index" not in missing_primary["artifactLocation"]
    assert "index" not in missing_related["artifactLocation"]


def test_sarif_omits_ambiguous_duplicate_asset_index() -> None:
    file_url = "https://example.com/static/duplicate.js"
    finding = Finding(
        id="ambiguous-primary",
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="ambiguous-primary",
        evidence=Evidence(
            file_url=file_url,
            file_hash="same-body",
            line=10,
        ),
        extracted_value="/api/ambiguous",
    )
    report = Report(
        assets=[
            JSAsset(url=file_url, content_hash="same-body", size=10),
            JSAsset(url=file_url, content_hash="same-body", size=10),
        ],
        findings=[finding],
    )

    result = json.loads(SARIFReporter(mask_secrets=False).generate(report))["runs"][0][
        "results"
    ][0]

    assert "index" not in result["locations"][0]["physicalLocation"]["artifactLocation"]


def test_sarif_reporter_defines_every_mapped_rule_id():
    """Every ruleId that _get_rule_id can emit MUST be defined in tool.driver.rules -- otherwise the
    SARIF references an undefined rule and GitHub Code Scanning drops the result. Guards the whole
    category->id map (not just SINK/UPLOAD) so this class of gap cannot be reintroduced."""
    reporter = SARIFReporter()
    defined_ids = {r["id"] for r in reporter._generate_rules()}
    for category in Category:
        stub = Finding(
            rule_id="x", category=category, severity=Severity.HIGH,
            confidence=Confidence.HIGH, title="t",
            evidence=Evidence(file_url="f", file_hash="h", line=1),
            extracted_value="x",
        )
        rid = reporter._get_rule_id(stub)
        assert rid in defined_ids, f"category {category} -> ruleId {rid} has no rule definition"


def test_sarif_reporter_defines_sink_and_upload_rules():
    """SINK (DOM-XSS) and UPLOAD findings -- the highest-value results -- must serialize to VALID
    SARIF: their ruleId resolves to a defined rule with the expected level and CWE tag."""
    sink = Finding(
        rule_id="taint", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="Confirmed DOM-XSS",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=10),
        extracted_value=".html()", value_type="taint_flow",
    )
    upload = Finding(
        rule_id="upload-detector", category=Category.UPLOAD, severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM, title="Client-side upload validation",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=20),
        extracted_value="allowedExt", value_type="client_side_file_validation",
    )
    sarif = json.loads(SARIFReporter().generate(Report(findings=[sink, upload])))
    rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    result_ids = {res["ruleId"] for res in sarif["runs"][0]["results"]}

    assert result_ids == {"JSFINDER006", "JSFINDER007"}
    assert result_ids <= set(rules)  # every referenced rule is defined
    assert rules["JSFINDER006"]["defaultConfiguration"]["level"] == "error"
    assert "CWE-79" in rules["JSFINDER006"]["properties"]["tags"]
    assert rules["JSFINDER007"]["defaultConfiguration"]["level"] == "warning"
    assert "CWE-434" in rules["JSFINDER007"]["properties"]["tags"]


def test_json_reporter_prefers_original_source_location():
    """JSON should emit original source-map-backed evidence while preserving normalized metadata."""
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/static/app.js",
            file_hash="hash-endpoint",
            line=40,
            column=2,
            snippet='fetch("/api/users")',
            snippet_lines=(39, 41),
            original_file_url="src/app.ts",
            original_line=12,
            original_column=4,
        ),
        extracted_value="/api/users",
        metadata={
            "original_snippet": 'const endpoint = "/api/users";',
            "original_snippet_lines": [11, 13],
        },
    )
    report = Report(findings=[finding])

    data = json.loads(JSONReporter().generate(report))
    finding_data = data["findings"][0]

    assert finding_data["evidence"]["file_url"] == "src/app.ts"
    assert finding_data["evidence"]["line"] == 12
    assert finding_data["evidence"]["column"] == 4
    assert finding_data["evidence"]["snippet"] == 'const endpoint = "/api/users";'
    assert finding_data["metadata"]["normalized_evidence"]["file_url"] == "https://example.com/static/app.js"


def test_json_reporter_can_include_raw_asset_content():
    """JSON include_raw should preserve stored asset payloads for explicit debugging use."""
    report = Report(
        assets=[
            JSAsset(
                url="file:///bundle.js",
                content_hash="hash-bundle",
                content=b'console.log("x")',
            )
        ]
    )

    data = json.loads(JSONReporter(include_raw=True).generate(report))

    assert data["assets"][0]["content"]


def test_dashboard_embeds_machine_readable_json_without_raw_asset_content():
    """HTML should embed safe machine-readable JSON without leaking raw asset bytes."""
    report = Report(
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=Evidence(
                    file_url="https://example.com/static/app.js",
                    file_hash="hash-endpoint",
                    line=12,
                    column=2,
                    snippet='fetch("</script><script>alert(1)</script>")',
                ),
                extracted_value='</script><script>alert(1)</script>',
            )
        ],
        assets=[
            JSAsset(
                url="file:///bundle.js",
                content_hash="hash-bundle",
                content=b'console.log("secret raw content")',
            )
        ],
    )

    html = DashboardReporter().generate(report)
    embedded_json = html.split('<script id="bundleInspector-report-data" type="application/json">', 1)[1].split("</script>", 1)[0]

    # All "<" escaped to <: no raw </script> or <script> can break out.
    assert "</script>" not in embedded_json
    assert "<script>" not in embedded_json
    assert "\\u003c" in embedded_json
    assert "secret raw content" not in embedded_json
    data = json.loads(embedded_json)  # < is valid JSON, decodes back to "<"
    assert data["findings"][0]["extracted_value"] == '</script><script>alert(1)</script>'
    assert "content" not in data["assets"][0]


def test_dashboard_escapes_script_end_tag_case_insensitively():
    """Embedded JSON should escape mixed-case script end tags as well."""
    report = Report(
        findings=[
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=Evidence(
                    file_url="https://example.com/static/app.js",
                    file_hash="hash-endpoint",
                    line=12,
                    column=2,
                    snippet='fetch("</SCRIPT>")',
                ),
                extracted_value='</SCRIPT>',
            )
        ],
    )

    html = DashboardReporter().generate(report)
    embedded_json = html.split('<script id="bundleInspector-report-data" type="application/json">', 1)[1].split("</script>", 1)[0]

    # Every "<" is escaped to its JSON unicode escape, so no </script variant (any case,
    # any following char) can break out of the embedded <script> block.
    assert "</SCRIPT>" not in embedded_json
    assert "<" not in embedded_json
    assert "\\u003c/SCRIPT>" in embedded_json


def test_dashboard_shows_original_source_location_and_snippet():
    """HTML should render original source-map-backed location and snippet details."""
    finding = Finding(
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.com/static/app.js",
            file_hash="hash-endpoint",
            line=40,
            column=2,
            snippet='fetch("/api/users")',
            snippet_lines=(39, 41),
            original_file_url="src/app.ts",
            original_line=12,
            original_column=4,
        ),
        extracted_value="/api/users",
        metadata={
            "original_snippet": 'const endpoint = "/api/users";',
            "original_snippet_lines": [11, 13],
        },
    )
    report = Report(findings=[finding])

    html = DashboardReporter().generate(report)
    data = _island(html, _REPORT_MARKER)
    ev = data["findings"][0]["evidence"]
    # both the minified location and the source-mapped original location are carried in island 1
    assert ev["file_url"] == "https://example.com/static/app.js" and ev["line"] == 40
    assert ev["original_file_url"] == "src/app.ts" and ev["original_line"] == 12
    # the original snippet is carried (drawer.js renders it under an ORIGINAL SOURCE caption, escaped)
    assert data["findings"][0]["metadata"]["original_snippet"] == 'const endpoint = "/api/users";'
    assert "ORIGINAL SOURCE" in html


def test_dashboard_demotes_and_labels_noise_findings():
    """Likely-FP / vendor findings are demoted (sorted last), dimmed, badged, and hideable via the
    noise toggle -- never dropped. A real finding sorts before a noise one."""
    real = Finding(
        rule_id="sink-detector", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.MEDIUM, title="Real sink",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=10),
        extracted_value=".html()", value_type="dom_html_sink",
    )
    noise = Finding(
        rule_id="secret-detector", category=Category.SECRET, severity=Severity.MEDIUM,
        confidence=Confidence.LOW, title="Vendor secret",
        evidence=Evidence(file_url="https://x/jquery.min.js", file_hash="h", line=2),
        extracted_value="regexnoise", value_type="potential_secret",
        metadata={"third_party_file": "jquery", "likely_fp": True,
                  "fp_reason": "third-party library file (jquery)"},
    )
    html = DashboardReporter().generate(Report(findings=[noise, real]))  # noise passed first...
    data = _island(html, _REPORT_MARKER)
    model = _island(html, _MODEL_MARKER)
    # every finding is kept in the report (demoted, not dropped)
    assert {"Real sink", "Vendor secret"} <= {f["title"] for f in data["findings"]}
    ni, ri = _finding_index(data, "Vendor secret"), _finding_index(data, "Real sink")
    frags = model["fragments"]
    # the vendor finding is flagged demoted / likely-FP; the real one is not
    assert frags[str(ni)]["noise"] is True and frags[str(ni)]["likely_fp"] is True
    assert frags[str(ri)]["noise"] is False
    # it is indexed under the 'demoted' status facet (drives the sort-last + filter in the UI)
    assert ni in model["facets"]["status"]["demoted"]
    assert ri not in model["facets"]["status"].get("demoted", [])
    # the UI carries the LIKELY FP label (drawer.js, inlined)
    assert "LIKELY FP" in html


def test_dashboard_shows_download_surface_badge_and_risk():
    """A file-download endpoint gets a DOWNLOAD badge, the specific risk, and the dangerous param."""
    from bundleInspector.core.download_surface import annotate_download_surfaces
    ep = Finding(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.LOW,
        confidence=Confidence.MEDIUM, title="API Endpoint: /getFile.do",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=1),
        extracted_value="/getFile.do?fileNm=report.pdf", value_type="api_path", metadata={},
    )
    r = Report(findings=[ep])
    assert annotate_download_surfaces(r) == 1
    html = DashboardReporter().generate(r)
    dl = _island(html, _MODEL_MARKER)["fragments"]["0"]["download"]
    # the download surface is carried with its risk + the dangerous parameter (drawer renders both)
    assert dl and dl["is_download"] and dl["primary_risk"] == "path_traversal"
    assert "fileNm" in dl["note"]
    assert "DOWNLOAD:" in html  # the drawer badge label (drawer.js, inlined)


def test_dashboard_severity_split_is_consistent_with_the_noise_demotion():
    """The operational severity distribution uses effective priority while preserving demoted
    membership: a vendor raw-CRITICAL appears as demoted INFO, not actionable CRITICAL."""
    crit_vendor = Finding(
        rule_id="secret-detector", category=Category.SECRET, severity=Severity.CRITICAL,
        confidence=Confidence.HIGH, title="Hardcoded Private Key",
        evidence=Evidence(file_url="https://x/jsencrypt.min.js", file_hash="h", line=1),
        extracted_value="-----BEGIN", value_type="private_key",
        metadata={"third_party_file": "jsencrypt", "likely_fp": True, "fp_reason": "vendor"},
    )
    high_fp = Finding(
        rule_id="sink-detector", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.MEDIUM, title="Real sink",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=9),
        extracted_value=".html()", value_type="dom_html_sink",
    )
    html = DashboardReporter().generate(Report(findings=[crit_vendor, high_fp]))
    split = _island(html, _MODEL_MARKER)["rollups"]["severity_split"]
    by = {row["sev"]: (row["first_party"], row["demoted"], row["total"]) for row in split}
    assert by["info"] == (0, 1, 1)       # vendor raw-CRITICAL is operationally demoted to INFO
    assert "critical" not in by
    assert by["high"] == (1, 0, 1)       # real HIGH: 1 first-party
    # columns are internally consistent
    assert sum(v[0] for v in by.values()) == 1   # first-party total
    assert sum(v[1] for v in by.values()) == 1   # demoted total
    assert sum(v[2] for v in by.values()) == 2   # grand total


def test_dashboard_hides_noise_by_default_with_banner():
    """Noise (vendor / likely-FP) is HIDDEN by default so the FP reduction is visible; a banner
    states the counts and the toggle can reveal it (findings stay in the report)."""
    real = Finding(
        rule_id="sink-detector", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.MEDIUM, title="Real sink",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=10),
        extracted_value=".html()", value_type="dom_html_sink",
    )
    noise = Finding(
        rule_id="secret-detector", category=Category.SECRET, severity=Severity.MEDIUM,
        confidence=Confidence.LOW, title="Vendor secret",
        evidence=Evidence(file_url="https://x/jquery.min.js", file_hash="h", line=2),
        extracted_value="regexnoise", value_type="potential_secret",
        metadata={"third_party_file": "jquery", "likely_fp": True, "fp_reason": "vendor"},
    )
    html = DashboardReporter().generate(Report(findings=[real, noise]))
    data = _island(html, _REPORT_MARKER)
    model = _island(html, _MODEL_MARKER)
    ni = _finding_index(data, "Vendor secret")
    # the noise finding is demoted (flagged), and KEPT in the report (recoverable via the Status facet)
    assert model["fragments"][str(ni)]["noise"] is True
    assert ni in model["facets"]["status"]["demoted"]
    assert data["findings"][ni]["title"] == "Vendor secret"
    # the demoted-vs-first-party counts the honest-framing note discloses are correct AT THE DATA LAYER
    # (this is what the note's "N of M findings are demoted" is built from; catches a demotion-count
    # or is_noise-classification regression that a source-string check could not).
    assert model["rollups"]["first_party_vs_demoted"] == {"first_party": 1, "demoted": 1}
    # honest framing: the shipped dashboard uses honest wording and never calls demoted findings
    # real / "likely-real". (The note's per-section render + base-relative count is asserted by the
    # standing headless smoke, which pins the rendered "1 of N ... not all ... confirmed vulnerabilities".)
    assert "not all listed findings are confirmed vulnerabilities" in html
    assert "likely-real" not in html


def test_dashboard_never_demotes_confirmed_flow_even_in_vendor_file():
    """INVARIANT: a CONFIRMED source->sink taint flow must never be treated as noise, even when it
    lives in a vendor-classified file (third_party_file set)."""
    confirmed = Finding(
        rule_id="taint", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="Confirmed flow in vendor bundle",
        evidence=Evidence(file_url="https://x/assets/jquery.min.js", file_hash="h", line=9),
        extracted_value=".html()", value_type="taint_flow",
        metadata={"confirmed": True, "third_party_file": "jquery",
                  "sink_source": "location.hash", "sink": ".html()"},
    )
    html = DashboardReporter().generate(Report(findings=[confirmed]))
    model = _island(html, _MODEL_MARKER)
    frag = model["fragments"]["0"]
    # a confirmed flow is NOT demoted even in a vendor file: noise=false, confirmed=true, no likely-FP
    assert frag["noise"] is False and frag["confirmed"] is True and frag["likely_fp"] is False
    assert 0 in model["facets"]["status"].get("confirmed", [])
    assert 0 not in model["facets"]["status"].get("demoted", [])


def test_dashboard_surfaces_the_dangerous_field():
    """A sink finding names the actual value that reaches the sink (WHERE it is vulnerable)."""
    finding = Finding(
        rule_id="sink-detector", category=Category.SINK, severity=Severity.HIGH,
        confidence=Confidence.MEDIUM, title="html attr injection",
        evidence=Evidence(file_url="https://x/app.js", file_hash="h", line=1),
        extracted_value="html src= injection", value_type="dom_attr_injection",
        metadata={"sink_source": "item.image_url", "sink_attr": "src"},
    )
    html = DashboardReporter().generate(Report(findings=[finding]))
    frag = _island(html, _MODEL_MARKER)["fragments"]["0"]
    # the sink's dangerous value (what actually reaches the sink) is surfaced for the drawer
    assert frag["danger_value"] == "item.image_url"
    assert "Dangerous value" in html  # the drawer section label (drawer.js, inlined)


def test_dashboard_does_not_leak_raw_secret_via_matched_text():
    """The raw secret must not survive anywhere in the HTML -- including metadata.matched_text,
    which is embedded verbatim in the report JSON. mask_secret_findings sweeps the whole tree."""
    secret = "abcdefghijklmnopqrstuvwxyz123456"
    finding = Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        title="Hardcoded Session Token",
        evidence=Evidence(
            file_url="https://example.com/static/app.js", file_hash="h", line=12,
            snippet=f'const authorization = "Bearer {secret}";',
        ),
        extracted_value=secret,
        metadata={"matched_text": f'authorization = "Bearer {secret}"'},
    )
    html = DashboardReporter().generate(Report(findings=[finding]))
    assert secret not in html


def test_dashboard_shows_distinct_matched_text_when_value_is_captured():
    """The dashboard highlights matched context while fully redacting mixed credential values."""
    finding = Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        title="Hardcoded Session Token",
        evidence=Evidence(
            file_url="https://example.com/static/app.js",
            file_hash="hash-secret",
            line=12,
            column=4,
            snippet='const authorization = "Bearer abcdefghijklmnopqrstuvwxyz123456";',
        ),
        extracted_value="abcdefghijklmnopqrstuvwxyz123456",
        metadata={
            "matched_text": 'authorization = "Bearer abcdefghijklmnopqrstuvwxyz123456"',
        },
    )
    report = Report(findings=[finding])

    html = DashboardReporter().generate(report)
    snippet = _island(html, _MODEL_MARKER)["fragments"]["0"]["snippet_html"]

    # The finding is surfaced by highlighting the matched region inside the code snippet (the drawer
    # injects this Python-produced, autoescaped + masked snippet_html), so the reader sees exactly what
    # in the code triggered it. `Bearer <mask>` is a mixed semantic credential value, so the whole
    # assignment value is redacted while the surrounding variable remains visible.
    assert '<mark>authorization = &quot;***redacted***&quot;</mark>' in snippet
    assert "abcdefghijklmnopqrstuvwxyz123456" not in html


def test_wordlist_reporter_params_only_uses_endpoint_snippets():
    """Parameter wordlists should not harvest names from non-endpoint findings."""
    report = Report(
        findings=[
            Finding(
                rule_id="secret-detector",
                category=Category.SECRET,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Secret",
                evidence=Evidence(
                    file_url="file:///bundle.js",
                    file_hash="hash-secret",
                    line=1,
                    column=0,
                    snippet="{ userId: 1, accountId: 2 }",
                ),
                extracted_value="Bearer token",
            ),
            Finding(
                rule_id="endpoint-detector",
                category=Category.ENDPOINT,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Endpoint",
                evidence=Evidence(
                    file_url="file:///bundle.js",
                    file_hash="hash-endpoint",
                    line=2,
                    column=0,
                    snippet='fetch("/api/users?teamId=1")',
                ),
                extracted_value="/api/users?teamId=1",
                value_type="api_endpoint",
            ),
        ]
    )

    params = WordlistReporter(mode="params").generate(report).splitlines()

    assert "teamId" in params
    assert "userId" not in params
    assert "accountId" not in params


def test_wordlist_reporter_excludes_dynamic_import_inventory() -> None:
    dynamic_import = Finding(
        rule_id="chunk-analyzer",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="Dynamic import",
        evidence=Evidence(
            file_url="file:///bundle.js",
            file_hash="hash-import",
            line=1,
            snippet='import("/admin?moduleId=1")',
        ),
        extracted_value="/admin?moduleId=1",
        value_type="dynamic_import",
    )

    report = Report(findings=[dynamic_import])

    assert WordlistReporter(mode="endpoints").generate(report) == "\n"
    assert WordlistReporter(mode="params").generate(report) == "\n"


def test_json_reporter_masks_secret_in_colocated_nonsecret_finding():
    """A secret that appears verbatim in a NON-secret finding's evidence snippet must also be
    redacted -- masking was category-scoped and leaked the secret via co-located endpoint findings."""
    secret = "sk_live_0123456789abcdefghij0123"
    secret_f = Finding(
        rule_id="secret-detector", category=Category.SECRET, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="Secret",
        evidence=Evidence(file_url="f", file_hash="h", line=1, snippet=f'k = "{secret}"'),
        extracted_value=secret, value_type="secret_value",
    )
    endpoint_f = Finding(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.MEDIUM,
        confidence=Confidence.HIGH, title="Endpoint",
        evidence=Evidence(file_url="f", file_hash="h", line=2,
                          snippet=f'fetch("/api/data", {{headers: {{Authorization: "Bearer {secret}"}}}})'),
        extracted_value="/api/data",
    )
    out = JSONReporter().generate(Report(findings=[secret_f, endpoint_f]))
    assert secret not in out


def test_mask_secret_findings_redacts_colocated_nonsecret_finding():
    """base.mask_secret_findings (used by HTML/SARIF) must redact the secret from a co-located
    non-secret finding's snippet, not only the SECRET finding's own."""
    from bundleInspector.reporter.base import mask_secret_findings
    secret = "sk_live_0123456789abcdefghij0123"
    secret_f = Finding(
        rule_id="s", category=Category.SECRET, severity=Severity.HIGH, confidence=Confidence.HIGH,
        title="Secret", evidence=Evidence(file_url="f", file_hash="h", line=1, snippet=f'k="{secret}"'),
        extracted_value=secret,
    )
    endpoint_f = Finding(
        rule_id="e", category=Category.ENDPOINT, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
        title="Endpoint", evidence=Evidence(file_url="f", file_hash="h", line=2, snippet=f"Bearer {secret}"),
        extracted_value="/api/data",
    )
    mask_secret_findings(Report(findings=[secret_f, endpoint_f]))
    assert secret not in (endpoint_f.evidence.snippet or "")
    assert secret not in (secret_f.evidence.snippet or "")


def test_wordlist_reporter_does_not_leak_url_credentials():
    """A credentialed endpoint URL must not emit its userinfo (user:pass) into the domain wordlist;
    only the host is used (netloc.split(':')[0] previously emitted the username)."""
    ep = Finding(
        rule_id="endpoint-detector", category=Category.ENDPOINT, severity=Severity.MEDIUM,
        confidence=Confidence.HIGH, title="Endpoint",
        evidence=Evidence(file_url="f", file_hash="h", line=1),
        extracted_value="https://admin:s3cr3tTOKEN@api.internal.example.com/v1/users",
        value_type="full_url",
    )
    lines = WordlistReporter(mode="domains").generate(Report(findings=[ep])).splitlines()
    assert not any("s3cr3tTOKEN" in ln for ln in lines)
    assert "admin" not in lines
    assert "api.internal.example.com" in lines
