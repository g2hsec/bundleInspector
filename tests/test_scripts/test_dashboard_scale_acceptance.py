"""Focused tests for the controlled V2 dashboard browser acceptance harness."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT_PATH = (
    Path(__file__).resolve().parents[2]
    / "scripts"
    / "run_dashboard_scale_acceptance.py"
)
SPEC = importlib.util.spec_from_file_location(
    "dashboard_scale_acceptance_script",
    SCRIPT_PATH,
)
assert SPEC is not None and SPEC.loader is not None
SCRIPT_MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SCRIPT_MODULE
SPEC.loader.exec_module(SCRIPT_MODULE)

FULL_SPECS = SCRIPT_MODULE.FULL_SPECS
_TIMING_KEYS = SCRIPT_MODULE._TIMING_KEYS
_browser_url_allowed = SCRIPT_MODULE._browser_url_allowed
_cohort_checks = SCRIPT_MODULE._cohort_checks
evaluate_full_results = SCRIPT_MODULE.evaluate_full_results


def _result(spec, *, timing_seconds: float, rss_bytes: int):
    return {
        "cohort": spec.name,
        "asset_count": spec.asset_count,
        "finding_count": spec.finding_count,
        "fresh_package_valid": True,
        "fresh_authenticated_page_count": 4,
        "chunk_count": 4,
        "package_restart_read": True,
        "finding_chunk_count": 2,
        "successful_finding_chunk_request_count": 2,
        "server_failed_request_count": 0,
        "failed_authenticated_page_request_count": 0,
        "timings": dict.fromkeys(_TIMING_KEYS, timing_seconds),
        "total_browser_wall_seconds": 5.0,
        "browser_rss_baseline_bytes": rss_bytes // 2,
        "browser_rss_peak_bytes": rss_bytes,
        "browser_rss_delta_bytes": rss_bytes // 2,
        "max_dom_rows": 50,
        "restart_max_dom_rows": 50,
        "dashboard_cache_pages": 2,
        "dashboard_cache_bytes": 2_000,
        "manifest_byte_length": 1_000,
        "max_chunk_bytes": 2_000,
        "max_chunk_records": 100,
        "dashboard_shell_bytes": 20_000,
        "external_request_count": 0,
        "console_error_count": 0,
        "page_error_count": 0,
        "unhandled_rejection_count": 0,
        "request_failure_count": 0,
        "chromium_request_abort_event_count": 0,
        "non_abort_request_failure_event_count": 0,
        "failed_response_count": 0,
        "restart_external_request_count": 0,
        "restart_console_error_count": 0,
        "restart_page_error_count": 0,
        "restart_unhandled_rejection_count": 0,
        "restart_request_failure_count": 0,
        "restart_chromium_request_abort_event_count": 0,
        "restart_non_abort_request_failure_event_count": 0,
        "restart_failed_response_count": 0,
        "browser_visible_leak_count": 0,
        "restart_browser_visible_leak_count": 0,
        "order_exact": True,
        "restart_deterministic": True,
        "authority_entry_count": 0,
    }


def _passing_results():
    medium, large = FULL_SPECS
    return {
        "medium": _result(medium, timing_seconds=1.0, rss_bytes=200_000_000),
        "large": _result(large, timing_seconds=10.0, rss_bytes=500_000_000),
    }


def test_evaluator_accepts_linear_bounded_browser_results() -> None:
    evaluation = evaluate_full_results(_passing_results())

    assert evaluation["passed"] is True
    assert all(evaluation["checks"].values())
    assert evaluation["ratios"]["large_to_medium_normalized_browser_rss"] == 0.25


def test_evaluator_rejects_quadratic_operation_wall_slope() -> None:
    results = _passing_results()
    results["large"]["timings"]["search_wall_seconds"] = 100.0

    evaluation = evaluate_full_results(results)

    assert evaluation["checks"]["non_quadratic_wall_slope"] is False
    assert evaluation["passed"] is False


def test_cohort_gate_rejects_dom_external_request_and_authority() -> None:
    result = _passing_results()["medium"]
    result["max_dom_rows"] = 51
    result["external_request_count"] = 1
    result["authority_entry_count"] = 1

    checks = _cohort_checks(result)

    assert checks["dom_bounded"] is False
    assert checks["browser_errors_absent"] is False
    assert checks["no_forbidden_authority"] is False


def test_authenticated_request_gate_keeps_chromium_abort_events_visible() -> None:
    result = _passing_results()["medium"]
    result["request_failure_count"] = 2
    result["chromium_request_abort_event_count"] = 2

    checks = _cohort_checks(result)

    assert checks["browser_errors_absent"] is True
    assert checks["authenticated_page_request_failures_absent"] is True

    result["failed_authenticated_page_request_count"] = 1
    assert _cohort_checks(result)["authenticated_page_request_failures_absent"] is False


def test_browser_url_policy_is_exact_loopback_origin() -> None:
    origin = "http://127.0.0.1:43123"

    assert _browser_url_allowed(origin + "/index.html", origin) is True
    assert _browser_url_allowed("http://localhost:43123/index.html", origin) is False
    assert _browser_url_allowed("http://127.0.0.1:43124/index.html", origin) is False
    assert _browser_url_allowed("https://127.0.0.1:43123/index.html", origin) is False
    assert _browser_url_allowed("https://example.invalid/", origin) is False


def test_cli_requires_explicit_execute_and_refuses_existing_output(
    tmp_path: Path,
) -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    missing_execute = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--output-dir", str(tmp_path / "missing")],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    existing = tmp_path / "existing"
    existing.mkdir()
    refuses_existing = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--execute",
            "--mode",
            "smoke",
            "--output-dir",
            str(existing),
        ],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert missing_execute.returncode == 2
    assert "explicit_execute_required" in missing_execute.stderr
    assert refuses_existing.returncode == 2
    assert "output_exists" in refuses_existing.stderr


@pytest.mark.skipif(os.name != "nt", reason="Windows Chromium acceptance target")
def test_tiny_browser_smoke_exercises_authenticated_v2_paths(tmp_path: Path) -> None:
    output_dir = tmp_path / "dashboard-smoke"
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")

    completed = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--execute",
            "--mode",
            "smoke",
            "--output-dir",
            str(output_dir),
        ],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=90,
    )

    assert completed.returncode == 0, completed.stderr
    summary = json.loads((output_dir / "dashboard-scale-summary.json").read_text())
    assert summary["passed"] is True
    assert all(summary["checks"].values())
    assert summary["stream_leak_count"] == 0
    assert summary["artifact_leak_count"] == 0
    assert summary["authority_entry_count"] == 0
    assert summary["cohorts"]["dashboard-smoke"]["max_dom_rows"] <= 50
