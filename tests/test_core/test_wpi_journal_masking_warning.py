"""WP-I I-06: journal-finalized (isolated) reports carry the OUT-01 legacy-masking warning.

``finalize_report`` attaches one idempotent legacy-masking warning to every report. The isolated
pipeline finalizes a native report header over durable journal rows with ``finalize_journal_report``
instead; the persisted header (store / MCP copy) must carry exactly the same warning, without
materializing the rows.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import bundleInspector.cli as cli_module
from bundleInspector.config import Config
from bundleInspector.core.journal_report import finalize_journal_report
from bundleInspector.core.report_finalizer import (
    LEGACY_MASKING_WARNING_PREFIX,
    finalize_report,
    legacy_masking_warning,
)
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingJournal,
    JournalFindings,
)
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_TOKEN = "wpitok_" + "Qw3Er5Ty7U"


def _rules(**overrides: Any) -> dict[str, Any]:
    return {"mask_secrets": False, "secret_visible_chars": 4, "custom_rules_file": None, **overrides}


def _finding(finding_id: str, metadata: dict[str, Any] | None = None) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="wpi-mask-rule",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Internal token",
        evidence=Evidence(file_url="https://app.example/app.js", file_hash="h", line=1),
        extracted_value=_TOKEN,
        value_type="secret_value",
        metadata=metadata or {},
    )


def _masking(report: Report) -> list[str]:
    return [entry for entry in report.warnings if entry.startswith(LEGACY_MASKING_WARNING_PREFIX)]


def _journal_and_native(
    tmp_path: Path, rules: dict[str, Any], findings: list[Finding], warnings: list[str] | None = None,
) -> tuple[Report, JournalFindings, Report]:
    original = Report(
        id="wpi-journal-report",
        job_id="wpi-journal-job",
        findings=findings,
        config={"rules": rules},
        warnings=list(warnings or []),
    )
    native = original.model_copy(deep=True)
    finalize_report(native, provision_join_context=False)
    header = original.model_copy(deep=True, update={"findings": []})
    journal = AnalysisFindingJournal(
        tmp_path / "rows", job_id="wpi-journal-job", cipher=AESGCM(bytes(range(32))),
    )
    rows = JournalFindings(journal)
    rows.extend(original.model_copy(deep=True).findings)
    return header, rows, native


@pytest.mark.parametrize(
    "rules",
    [
        _rules(mask_secrets=True),
        _rules(secret_visible_chars=2),
        _rules(mask_secrets=True, secret_visible_chars=0),
    ],
)
def test_journal_header_carries_the_same_single_warning_as_native_finalization(
    tmp_path: Path, rules: dict[str, Any],
) -> None:
    header, rows, native = _journal_and_native(tmp_path, rules, [_finding("a")])

    finalize_journal_report(header, rows, provision_join_context=False)

    assert len(_masking(native)) == 1
    assert _masking(header) == _masking(native)
    assert header.warnings == native.warnings


def test_journal_warning_is_idempotent_and_replaces_a_stale_entry(tmp_path: Path) -> None:
    stale = legacy_masking_warning(["rules.secret_visible_chars=9"])
    header, rows, _native = _journal_and_native(
        tmp_path, _rules(mask_secrets=True), [_finding("a")], warnings=["unrelated", stale],
    )

    _result, finalized = finalize_journal_report(header, rows, provision_join_context=False)
    first = list(header.warnings)
    finalize_journal_report(header, finalized, provision_join_context=False)

    assert header.warnings == first
    assert first[0] == "unrelated"
    assert _masking(header) == [legacy_masking_warning(["rules.mask_secrets=true"])]


def test_default_journal_report_gets_no_warning_and_loses_a_stale_one(tmp_path: Path) -> None:
    stale = legacy_masking_warning(["rules.mask_secrets=true"])
    header, rows, native = _journal_and_native(tmp_path, _rules(), [_finding("a")], warnings=[stale])

    finalize_journal_report(header, rows, provision_join_context=False)

    assert _masking(header) == [] == _masking(native)


def test_custom_rule_field_masks_are_counted_from_the_journal_rows(tmp_path: Path) -> None:
    masked = {"masked_fields": {"token": "wp****"}}
    header, rows, native = _journal_and_native(
        tmp_path,
        _rules(custom_rules_file="rules.yml"),
        [_finding("a", masked), _finding("b"), _finding("c", masked)],
    )

    finalize_journal_report(header, rows, provision_join_context=False)

    assert _masking(header) == _masking(native)
    assert "custom-rule extract.fields.*.mask on 2 finding(s)" in _masking(header)[0]


async def test_persisted_isolated_journal_report_carries_the_warning(tmp_path: Path) -> None:
    source = tmp_path / "input.js"
    source.write_text(f'const token = "{_TOKEN}";\nfetch("/api/items");', encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache",
        job_id="wpi-journal-persist",
        performance={"execution": "isolated", "workers": 1, "worker_start_timeout_s": 30.0},
    )
    config.rules.secret_visible_chars = 2

    report = await cli_module._run_local_analysis(
        [str(source)], recursive=False, include_json=False, verbose=False, quiet=True,
        config=config,
    )

    stored = await FindingStore(config.cache_dir / config.job_id).get_report(report.id)
    assert stored is not None
    expected = legacy_masking_warning(["rules.secret_visible_chars=2"])
    assert _masking(stored) == [expected]
    assert _masking(report) == [expected]
