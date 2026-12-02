"""WP-H OUT-01: ignored legacy masking options are announced in the console and the report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli_module
from bundleInspector.core.report_finalizer import (
    LEGACY_MASKING_WARNING_PREFIX,
    apply_legacy_masking_warning,
    finalize_report,
    legacy_masking_options,
)
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_SECRET = "wphtok_AbCdEf12"


def _rules(**overrides: Any) -> dict[str, Any]:
    return {"mask_secrets": False, "secret_visible_chars": 4, "custom_rules_file": None, **overrides}


def _finding(metadata: dict[str, Any] | None = None) -> Finding:
    return Finding(
        rule_id="wph-mask-rule",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Internal token",
        evidence=Evidence(file_url="https://app.example/app.js", file_hash="h", line=1),
        extracted_value=_SECRET,
        value_type="secret_value",
        metadata=metadata or {},
    )


def _masking_warnings(report: Report) -> list[str]:
    return [entry for entry in report.warnings if entry.startswith(LEGACY_MASKING_WARNING_PREFIX)]


# ------------------------------------------------------------------ option detection


def test_default_and_missing_rules_produce_no_warning() -> None:
    assert legacy_masking_options(Report(config={"rules": _rules()})) == ()
    assert legacy_masking_options(Report()) == ()
    assert legacy_masking_options(Report(config={"rules": "not-a-dict"})) == ()
    assert apply_legacy_masking_warning(Report(config={"rules": _rules()})) is None


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"mask_secrets": True}, ("rules.mask_secrets=true",)),
        ({"secret_visible_chars": 2}, ("rules.secret_visible_chars=2",)),
        ({"secret_visible_chars": 0}, ("rules.secret_visible_chars=0",)),
        ({"mask_secrets": True, "secret_visible_chars": 8},
         ("rules.mask_secrets=true", "rules.secret_visible_chars=8")),
        ({"mask_secrets": "true"}, ()),
        ({"secret_visible_chars": True}, ()),
        ({"secret_visible_chars": 4}, ()),
    ],
)
def test_config_options_are_detected_strictly(overrides: dict[str, Any],
                                              expected: tuple[str, ...]) -> None:
    assert legacy_masking_options(Report(config={"rules": _rules(**overrides)})) == expected


def test_custom_field_masks_are_evidenced_by_masked_fields_only_with_a_rules_file() -> None:
    masked = _finding({"extracted_fields": {"secret_value": _SECRET},
                       "masked_fields": {"secret_value": _SECRET}})
    plain = _finding({"extracted_fields": {"secret_value": _SECRET}})
    with_rules = Report(config={"rules": _rules(custom_rules_file="rules.json")},
                        findings=[masked, plain, masked.model_copy(deep=True)])
    without_rules = Report(config={"rules": _rules()}, findings=[masked])

    assert legacy_masking_options(with_rules) == (
        "custom-rule extract.fields.*.mask on 2 finding(s)",
    )
    assert legacy_masking_options(without_rules) == ()
    assert legacy_masking_options(with_rules, findings=[plain]) == ()


def test_warning_text_names_options_and_the_sharing_risk() -> None:
    report = Report(config={"rules": _rules(mask_secrets=True)})

    warning = apply_legacy_masking_warning(report)

    assert warning is not None
    assert warning.startswith(LEGACY_MASKING_WARNING_PREFIX)
    assert "rules.mask_secrets=true" in warning
    assert "reports contain original values" in warning
    assert "do not upload SARIF/JSON/HTML to shared systems without review" in warning


def test_apply_is_idempotent_replaces_stale_entries_and_keeps_other_warnings() -> None:
    report = Report(config={"rules": _rules(mask_secrets=True)}, warnings=["crawl warning"])

    apply_legacy_masking_warning(report)
    apply_legacy_masking_warning(report)
    assert report.warnings[0] == "crawl warning"
    assert len(_masking_warnings(report)) == 1

    report.config["rules"]["secret_visible_chars"] = 1
    apply_legacy_masking_warning(report)
    assert len(_masking_warnings(report)) == 1
    assert "rules.secret_visible_chars=1" in _masking_warnings(report)[0]

    report.config["rules"] = _rules()
    assert apply_legacy_masking_warning(report) is None
    assert report.warnings == ["crawl warning"]


# ------------------------------------------------------------------ report + reporters


def test_finalization_adds_the_warning_once_and_every_format_carries_it() -> None:
    report = Report(config={"rules": _rules(secret_visible_chars=2)}, findings=[_finding()])

    finalize_report(report, provision_join_context=False)
    finalize_report(report, provision_join_context=False)

    assert len(_masking_warnings(report)) == 1
    warning = _masking_warnings(report)[0]
    assert json.loads(JSONReporter().generate(report))["warnings"].count(warning) == 1
    sarif = json.loads(SARIFReporter().generate(report))
    notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert {"level": "warning", "message": {"text": warning}} in notes
    assert build_view_model(report)["coverage"]["warnings"].count(warning) == 1
    # Raw-value retention is unchanged: the warning never reintroduces masking.
    assert _SECRET in JSONReporter().generate(report)


def test_default_report_finalization_is_unchanged() -> None:
    report = Report(config={"rules": _rules()}, findings=[_finding()], warnings=["w"])
    finalize_report(report, provision_join_context=False)
    assert report.warnings == ["w"]


# ------------------------------------------------------------------ CLI end to end


def _write_config(tmp_path: Path, rules: dict[str, Any]) -> Path:
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "cache_dir": str(tmp_path / "cache"),
        "parser": {"beautify": False, "resolve_sourcemaps": False},
        "rules": rules,
    }), encoding="utf-8")
    return config_path


@pytest.mark.parametrize("quiet", [False, True])
def test_analyze_prints_the_warning_and_writes_it_into_the_report(
    tmp_path: Path, quiet: bool,
) -> None:
    source = tmp_path / "app.js"
    source.write_text(f'const token = "{_SECRET}"; fetch("/api/items");', encoding="utf-8")
    output = tmp_path / "out.json"
    args = ["analyze", str(source), "--config",
            str(_write_config(tmp_path, {"mask_secrets": True})), "--output", str(output),
            "--format", "json", "--no-banner"]
    if quiet:
        args.append("--quiet")

    result = CliRunner().invoke(cli_module.main, args, terminal_width=400)

    assert result.exit_code == 0, result.output
    printed = " ".join(result.output.split())
    assert LEGACY_MASKING_WARNING_PREFIX in printed
    assert "do not upload SARIF/JSON/HTML to shared systems without review" in printed
    data = json.loads(output.read_text(encoding="utf-8"))
    assert len([w for w in data["warnings"] if w.startswith(LEGACY_MASKING_WARNING_PREFIX)]) == 1


def test_analyze_without_legacy_options_prints_no_warning(tmp_path: Path) -> None:
    source = tmp_path / "app.js"
    source.write_text('fetch("/api/items");', encoding="utf-8")
    output = tmp_path / "out.json"

    result = CliRunner().invoke(cli_module.main, [
        "analyze", str(source), "--config", str(_write_config(tmp_path, {})),
        "--output", str(output), "--format", "json", "--quiet",
    ])

    assert result.exit_code == 0, result.output
    assert LEGACY_MASKING_WARNING_PREFIX not in result.output
    assert json.loads(output.read_text(encoding="utf-8"))["warnings"] == []


def test_custom_rule_field_mask_is_reported_and_value_is_retained(tmp_path: Path) -> None:
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps({"rules": [{
        "id": "wph-mask-rule",
        "title": "Internal token",
        "category": "secret",
        "severity": "high",
        "matcher": {"type": "regex", "pattern": "wphtok_[A-Za-z0-9]{8}", "capture_as": "token"},
        "extract": {"fields": {
            "secret_value": {"from_capture": "token", "mask": "keep_prefix_6_suffix_4"},
        }},
    }]}), encoding="utf-8")
    source = tmp_path / "app.js"
    source.write_text(f'const token = "{_SECRET}";', encoding="utf-8")
    output = tmp_path / "out.json"

    result = CliRunner().invoke(cli_module.main, [
        "analyze", str(source), "--config", str(_write_config(tmp_path, {})),
        "--rules-file", str(rules_file), "--output", str(output), "--format", "json",
        "--quiet",
    ], terminal_width=400)

    assert result.exit_code == 0, result.output
    data = json.loads(output.read_text(encoding="utf-8"))
    masked = [f for f in data["findings"] if f["metadata"].get("masked_fields")]
    assert masked and masked[0]["extracted_value"] == _SECRET
    warnings = [w for w in data["warnings"] if w.startswith(LEGACY_MASKING_WARNING_PREFIX)]
    assert len(warnings) == 1 and "custom-rule extract.fields.*.mask" in warnings[0]
    assert "custom-rule extract.fields.*.mask" in " ".join(result.output.split())


# ------------------------------------------------------------------ journal (isolated) path


async def test_journal_header_receives_the_warning_without_materializing_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from bundleInspector.config import Config, OutputFormat
    from bundleInspector.reporter.journal_command import (
        JournalCommandReport,
        journal_command_output,
    )
    from bundleInspector.reporter.source_session import report_source_session

    source = tmp_path / "input.js"
    source.write_text(f'const token = "{_SECRET}";\nfetch("/api/items");', encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id="wph-journal-mask",
        performance={"execution": "isolated", "workers": 1, "worker_start_timeout_s": 30.0},
    )
    config.rules.secret_visible_chars = 2
    config.output.format = OutputFormat.JSON

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("the masking notice must not materialize journal rows")

    with report_source_session(), journal_command_output(True):
        report = await cli_module._run_local_analysis(
            [str(source)], recursive=False, include_json=False, verbose=False, quiet=True,
            config=config, retain_asset_bodies=False,
        )
        assert type(report) is JournalCommandReport
        monkeypatch.setattr(JournalCommandReport, "materialize", forbidden)

        warning = cli_module._apply_legacy_masking_notice(report)
        again = cli_module._apply_legacy_masking_notice(report)

        assert warning is not None and warning == again
        assert _masking_warnings(report.header) == [warning]
        assert "rules.secret_visible_chars=2" in warning
        reporter = cli_module._build_reporter(config)
        assert cli_module._command_can_retain_journal(config, reporter)
        output = tmp_path / "out.json"
        cli_module._publish_streaming_output(reporter, report, output, config)
        data = json.loads(output.read_text(encoding="utf-8"))
        assert data["warnings"].count(warning) == 1
        assert report.header.findings == [] and not report._materialized
