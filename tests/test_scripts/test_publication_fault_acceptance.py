"""Focused tests for the controlled offline publication fault matrix."""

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
    / "run_publication_fault_acceptance.py"
)
SPEC = importlib.util.spec_from_file_location(
    "publication_fault_acceptance_script",
    SCRIPT_PATH,
)
assert SPEC is not None and SPEC.loader is not None
SCRIPT_MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SCRIPT_MODULE
SPEC.loader.exec_module(SCRIPT_MODULE)

FaultCase = SCRIPT_MODULE.FaultCase
FULL_CASES = SCRIPT_MODULE.FULL_CASES
_run_case = SCRIPT_MODULE._run_case
evaluate_results = SCRIPT_MODULE.evaluate_results


def _passing_results():
    return {
        case.name: {
            "passed": True,
            "passed_tests": case.expected_tests,
            "skipped_tests": 0,
            "stream_leak_count": 0,
        }
        for case in FULL_CASES
    }


def test_full_matrix_declares_all_design_boundaries_once() -> None:
    assert tuple(case.name for case in FULL_CASES) == (
        "candidate_enumeration",
        "dedup_sort",
        "spill_open_write_read_authentication",
        "shard_index_build",
        "scalar_scan",
        "sanitized_snapshot_serialization",
        "report_payload_chunk_write",
        "exact_head_write",
        "latest_head_write",
        "html_shell_chunk_rendering",
        "final_atomic_rename",
    )
    assert sum(case.expected_tests for case in FULL_CASES) == 25


def test_evaluator_accepts_closed_complete_matrix() -> None:
    evaluation = evaluate_results(_passing_results(), FULL_CASES)

    assert evaluation["passed"] is True
    assert all(evaluation["checks"].values())


def test_evaluator_rejects_failed_or_incomplete_case() -> None:
    results = _passing_results()
    results["final_atomic_rename"]["passed_tests"] = 0

    evaluation = evaluate_results(results, FULL_CASES)

    assert evaluation["checks"]["final_atomic_rename:passed"] is False
    assert evaluation["passed"] is False


def test_worker_timeout_returns_closed_numeric_result(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    case = FaultCase("timeout", ("tests/missing.py::test_missing",), 1)

    def raise_timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(
            cmd="pytest",
            timeout=1,
            output=b"SYNTHETIC_TIMEOUT_CANARY",
        )

    monkeypatch.setattr(SCRIPT_MODULE.subprocess, "run", raise_timeout)

    result = _run_case(case, tmp_path)

    assert result["passed"] is False
    assert result["exit_code"] == 124
    assert result["timed_out"] is True
    assert result["worker_internal_error"] is False
    assert result["stream_leak_count"] == 2
    assert "SYNTHETIC_TIMEOUT_CANARY" not in json.dumps(result, sort_keys=True)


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


@pytest.mark.skipif(os.name != "nt", reason="Windows publication fault target")
def test_smoke_matrix_exercises_two_failure_boundaries(tmp_path: Path) -> None:
    output_dir = tmp_path / "fault-smoke"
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
    summary_path = output_dir / "publication-fault-summary.json"
    summary = json.loads(summary_path.read_text())
    assert summary["passed"] is True
    assert all(summary["checks"].values())
    assert summary["case_count"] == 2
    assert summary["test_count"] == 2
    assert summary["new_spill_residue_count"] == 0
    assert summary["authority_entry_count"] == 0
    assert b"SYNTHETIC_" not in summary_path.read_bytes()
