"""Focused tests for the deterministic publication-scale acceptance harness."""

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
    / "run_publication_scale_acceptance.py"
)
SPEC = importlib.util.spec_from_file_location(
    "publication_scale_acceptance_script",
    SCRIPT_PATH,
)
assert SPEC is not None and SPEC.loader is not None
SCRIPT_MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SCRIPT_MODULE
SPEC.loader.exec_module(SCRIPT_MODULE)

CohortSpec = SCRIPT_MODULE.CohortSpec
FULL_COHORTS = SCRIPT_MODULE.FULL_COHORTS
_cohort_checks = SCRIPT_MODULE._cohort_checks
_raw_pattern = SCRIPT_MODULE._raw_pattern
evaluate_full_results = SCRIPT_MODULE.evaluate_full_results


def _result(spec, *, wall_seconds: float, rss_bytes: int, spill_bytes: int):
    published = spec.published_finding_count
    return {
        "cohort": spec.name,
        "capacity_profile": spec.capacity_profile,
        "asset_count": spec.asset_count,
        "finding_count_requested": spec.finding_count,
        "finding_count_published": published,
        "faulted_asset_count": spec.faulted_asset_count,
        "fault_rate_basis_points": spec.faulted_asset_count * 10_000 // spec.asset_count,
        "raw_pattern_bytes": spec.raw_pattern_bytes,
        "wall_seconds": wall_seconds,
        "wall_limit_seconds": 120,
        "peak_rss_delta_bytes": rss_bytes,
        "peak_spill_bytes": spill_bytes,
        "spill_limit_bytes": 128 * 1024 * 1024,
        "new_spill_residue_count": 0,
        "spill_ciphertext_leak_count": 0,
        "semantic_exact": True,
        "semantic_replace": True,
        "manifest_bytes": 1_000,
        "max_chunk_bytes": 1_000,
        "max_chunk_records": 100,
        "dashboard_shell_bytes": 1_000,
        "dashboard_cache_pages": 2,
        "dashboard_cache_bytes": 2_000,
        "package_page_validation": True,
        "package_restart_read": True,
        "package_root_exists": True,
        "package_stage_residue_count": 0,
        "authority_file_count": 0,
    }


def _passing_results():
    medium, large, faulted = FULL_COHORTS
    return {
        medium.name: _result(
            medium,
            wall_seconds=10.0,
            rss_bytes=20_000_000,
            spill_bytes=8_000_000,
        ),
        large.name: _result(
            large,
            wall_seconds=100.0,
            rss_bytes=100_000_000,
            spill_bytes=100_000_000,
        ),
        faulted.name: _result(
            faulted,
            wall_seconds=100.0,
            rss_bytes=100_000_000,
            spill_bytes=100_000_000,
        ),
    }


def test_full_evaluator_accepts_linear_bounded_results() -> None:
    evaluation = evaluate_full_results(_passing_results())

    assert evaluation["passed"] is True
    assert all(evaluation["checks"].values())


def test_full_evaluator_rejects_quadratic_work() -> None:
    results = _passing_results()
    results["large"]["wall_seconds"] = 120.0
    results["medium"]["wall_seconds"] = 1.0

    evaluation = evaluate_full_results(results)

    assert evaluation["checks"]["non_quadratic_work"] is False
    assert evaluation["passed"] is False


def test_cohort_gate_rejects_spill_residue_and_authority() -> None:
    spec = FULL_COHORTS[0]
    result = _result(spec, wall_seconds=10.0, rss_bytes=1, spill_bytes=1)
    result["new_spill_residue_count"] = 1
    result["authority_file_count"] = 1

    checks = _cohort_checks(result)

    assert checks["spill_cleanup"] is False
    assert checks["no_canonical_or_checkpoint_authority"] is False


def test_synthetic_patterns_have_exact_declared_size_and_are_unique() -> None:
    spec = CohortSpec("shape", 2, 3, 64, "desktop")
    patterns = {_raw_pattern(spec, ordinal) for ordinal in range(spec.finding_count)}

    assert len(patterns) == spec.finding_count
    assert {len(pattern.encode("ascii")) for pattern in patterns} == {64}


def test_cli_requires_explicit_execute_and_refuses_existing_output(tmp_path: Path) -> None:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "src")
    missing_execute = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--output-dir", str(tmp_path / "missing")],
        cwd=SCRIPT_PATH.parents[1],
        env=env,
        capture_output=True,
        text=True,
        check=False,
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
    )

    assert missing_execute.returncode == 2
    assert "explicit_execute_required" in missing_execute.stderr
    assert refuses_existing.returncode == 2
    assert "output_exists" in refuses_existing.stderr


@pytest.mark.skipif(os.name != "nt", reason="Windows scale acceptance target")
def test_tiny_smoke_cohort_exercises_production_paths(tmp_path: Path) -> None:
    output_dir = tmp_path / "smoke-output"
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
        timeout=30,
    )

    assert completed.returncode == 0, completed.stderr
    summary = json.loads((output_dir / "publication-scale-summary.json").read_text())
    assert summary["passed"] is True
    assert summary["stream_leak_count"] == 0
    assert summary["artifact_leak_count"] == 0
    assert summary["cohorts"]["smoke"]["fault_rate_basis_points"] == 1_250
