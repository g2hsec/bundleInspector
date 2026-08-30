#!/usr/bin/env python3
"""Run the controlled offline publication fault matrix in isolated pytest workers."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = REPOSITORY_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from bundleInspector.storage.atomic import atomic_publish_bytes  # noqa: E402

_SCHEMA = "bundleinspector.publication-fault-acceptance/v1"
_MAX_CASE_WALL_SECONDS = 60.0
_RAW_NEEDLES = (b"SYNTHETIC_", b"CANARY", b"private\\package")
_SPILL_PREFIX = "bundleinspector-redaction-"
_AUTHORITY_NAMES = frozenset(
    {
        "HEAD",
        ".latest-report-head",
        ".report-head-key",
        "checkpoint.json",
        "mcp.json",
    }
)
_PASSED_PATTERN = re.compile(rb"(?P<count>[0-9]+) passed")
_SKIPPED_PATTERN = re.compile(rb"(?P<count>[0-9]+) skipped")


class AcceptanceFailure(RuntimeError):
    """Closed failure code for the fault-matrix harness."""


@dataclass(frozen=True, slots=True)
class FaultCase:
    name: str
    nodes: tuple[str, ...]
    expected_tests: int


_PUBLICATION_RECOVERY = "tests/test_reporter/test_publication_recovery.py"
_PACKAGE_V2 = "tests/test_storage/test_report_package_v2.py"
_REDACTION_HARDENING = "tests/test_reporter/test_redaction_hardening.py"
_HEAD_STATE = "tests/test_storage/test_report_state_machine_v2_adversarial.py"

FULL_CASES: tuple[FaultCase, ...] = (
    FaultCase(
        "candidate_enumeration",
        (
            f"{_PUBLICATION_RECOVERY}::"
            "test_injected_sanitization_boundary_failure_closes_raw_free"
            "[candidate-enumeration]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_over_budget_legacy_failure_publishes_tier_a_and_preserves_generation",
        ),
        2,
    ),
    FaultCase(
        "dedup_sort",
        (
            f"{_PUBLICATION_RECOVERY}::"
            "test_injected_sanitization_boundary_failure_closes_raw_free[dedup-sort]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_scalable_shards_preserve_global_order_overlap_and_mask_closure[False]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_scalable_shards_preserve_global_order_overlap_and_mask_closure[True]",
        ),
        3,
    ),
    FaultCase(
        "spill_open_write_read_authentication",
        (
            f"{_PUBLICATION_RECOVERY}::"
            "test_secret_shard_writer_closes_paused_source_on_write_failure",
            f"{_PUBLICATION_RECOVERY}::"
            "test_authenticated_spill_fails_closed_and_cleans_up[tamper]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_authenticated_spill_fails_closed_and_cleans_up[truncate]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_authenticated_spill_fails_closed_and_cleans_up[wrong_key]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_authenticated_spill_quota_fails_closed_without_residue",
        ),
        5,
    ),
    FaultCase(
        "shard_index_build",
        (
            f"{_PUBLICATION_RECOVERY}::"
            "test_injected_sanitization_boundary_failure_closes_raw_free"
            "[shard-index-build]",
            f"{_PUBLICATION_RECOVERY}::"
            "test_scalable_index_releases_intermediate_spill_before_final_shards",
            f"{_PUBLICATION_RECOVERY}::"
            "test_scalable_matcher_loads_each_relevant_shard_once_per_pass",
        ),
        3,
    ),
    FaultCase(
        "scalar_scan",
        (
            f"{_PUBLICATION_RECOVERY}::"
            "test_injected_sanitization_boundary_failure_closes_raw_free[scalar-scan]",
            f"{_REDACTION_HARDENING}::"
            "test_redact_tree_bounds_repeated_scalar_and_key_work",
        ),
        2,
    ),
    FaultCase(
        "sanitized_snapshot_serialization",
        (
            f"{_PUBLICATION_RECOVERY}::"
            "test_snapshot_sealing_failure_closes_publication_attempt_raw_free",
        ),
        1,
    ),
    FaultCase(
        "report_payload_chunk_write",
        (
            f"{_PACKAGE_V2}::"
            "test_failed_v2_commit_cleans_stage_and_preserves_previous_v2_authority[chunk-write]",
            f"{_PACKAGE_V2}::"
            "test_failed_v2_commit_cleans_stage_and_preserves_previous_v2_authority[index-write]",
            f"{_PACKAGE_V2}::"
            "test_failed_v2_commit_cleans_stage_and_preserves_previous_v2_authority[manifest-write]",
        ),
        3,
    ),
    FaultCase(
        "exact_head_write",
        (
            f"{_HEAD_STATE}::"
            "test_atomic_commit_error_visibility_follows_durable_replacement[before-exact]",
            f"{_HEAD_STATE}::"
            "test_atomic_commit_error_visibility_follows_durable_replacement[after-exact]",
        ),
        2,
    ),
    FaultCase(
        "latest_head_write",
        (
            f"{_HEAD_STATE}::"
            "test_atomic_commit_error_visibility_follows_durable_replacement[before-latest]",
            f"{_HEAD_STATE}::"
            "test_atomic_commit_error_visibility_follows_durable_replacement[after-latest]",
        ),
        2,
    ),
    FaultCase(
        "html_shell_chunk_rendering",
        (
            f"{_PACKAGE_V2}::"
            "test_failed_v2_commit_cleans_stage_and_preserves_previous_v2_authority[render]",
        ),
        1,
    ),
    FaultCase(
        "final_atomic_rename",
        (
            f"{_PACKAGE_V2}::"
            "test_failed_v2_commit_cleans_stage_and_preserves_previous_v2_authority[final-rename]",
        ),
        1,
    ),
)
SMOKE_CASE_NAMES = frozenset(
    {"sanitized_snapshot_serialization", "final_atomic_rename"}
)


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise AcceptanceFailure(code)


def _spill_roots() -> frozenset[str]:
    try:
        return frozenset(
            path.name
            for path in Path(tempfile.gettempdir()).glob(_SPILL_PREFIX + "*")
            if path.is_dir() and not path.is_symlink()
        )
    except OSError:
        return frozenset()


def _pytest_temp_parent() -> Path:
    system_temp = Path(tempfile.gettempdir()).resolve()
    if os.name != "nt":
        return system_temp
    short_parent = Path(system_temp.anchor) / "bt"
    short_parent.mkdir(exist_ok=True)
    _require(
        short_parent.is_dir() and not short_parent.is_symlink(),
        "pytest_temp_parent_invalid",
    )
    return short_parent.resolve(strict=True)


def _authority_entry_count(root: Path) -> int:
    count = 0
    for path in root.rglob("*"):
        try:
            if path.is_symlink() or path.name in _AUTHORITY_NAMES:
                count += 1
        except OSError:
            count += 1
    return count


def _match_count(pattern: re.Pattern[bytes], payload: bytes) -> int:
    match = pattern.search(payload)
    return int(match.group("count")) if match is not None else 0


def _stream_leak_count(stdout: bytes, stderr: bytes) -> int:
    return sum(
        int(needle in stream)
        for needle in _RAW_NEEDLES
        for stream in (stdout, stderr)
    )


def _closed_worker_failure(
    case: FaultCase,
    *,
    started: float,
    stdout: bytes = b"",
    stderr: bytes = b"",
    timed_out: bool = False,
) -> dict[str, Any]:
    return {
        "case": case.name,
        "passed": False,
        "expected_tests": case.expected_tests,
        "passed_tests": _match_count(_PASSED_PATTERN, stdout),
        "skipped_tests": _match_count(_SKIPPED_PATTERN, stdout),
        "exit_code": 124 if timed_out else -1,
        "wall_seconds": round(time.perf_counter() - started, 6),
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "stream_leak_count": _stream_leak_count(stdout, stderr),
        "timed_out": timed_out,
        "worker_internal_error": not timed_out,
    }


def _subprocess_bytes(payload: bytes | str | None) -> bytes:
    if payload is None:
        return b""
    if isinstance(payload, bytes):
        return payload
    return payload.encode("utf-8", errors="replace")


def _run_case(
    case: FaultCase,
    temp_root: Path,
    *,
    case_index: int = 0,
) -> dict[str, Any]:
    case_temp = temp_root / f"c{case_index:02d}"
    _require(not case_temp.exists(), f"case_temp_exists_{case.name}")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SOURCE_ROOT)
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-W",
                "error",
                "--basetemp",
                str(case_temp),
                *case.nodes,
            ],
            cwd=REPOSITORY_ROOT,
            env=env,
            capture_output=True,
            check=False,
            timeout=_MAX_CASE_WALL_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        return _closed_worker_failure(
            case,
            started=started,
            stdout=_subprocess_bytes(exc.stdout),
            stderr=_subprocess_bytes(exc.stderr),
            timed_out=True,
        )
    except (OSError, subprocess.SubprocessError):
        return _closed_worker_failure(case, started=started)
    wall_seconds = round(time.perf_counter() - started, 6)
    passed_count = _match_count(_PASSED_PATTERN, completed.stdout)
    skipped_count = _match_count(_SKIPPED_PATTERN, completed.stdout)
    leak_count = _stream_leak_count(completed.stdout, completed.stderr)
    passed = (
        completed.returncode == 0
        and not completed.stderr
        and passed_count == case.expected_tests
        and skipped_count == 0
        and leak_count == 0
        and wall_seconds <= _MAX_CASE_WALL_SECONDS
    )
    return {
        "case": case.name,
        "passed": passed,
        "expected_tests": case.expected_tests,
        "passed_tests": passed_count,
        "skipped_tests": skipped_count,
        "exit_code": completed.returncode,
        "wall_seconds": wall_seconds,
        "stdout_bytes": len(completed.stdout),
        "stderr_bytes": len(completed.stderr),
        "stream_leak_count": leak_count,
        "timed_out": False,
        "worker_internal_error": False,
    }


def evaluate_results(
    results: dict[str, dict[str, Any]],
    cases: tuple[FaultCase, ...],
) -> dict[str, Any]:
    expected_names = {case.name for case in cases}
    _require(set(results) == expected_names, "case_set")
    checks = {
        f"{case.name}:passed": (
            results[case.name].get("passed") is True
            and results[case.name].get("passed_tests") == case.expected_tests
            and results[case.name].get("skipped_tests") == 0
            and results[case.name].get("stream_leak_count") == 0
        )
        for case in cases
    }
    return {"checks": checks, "passed": all(checks.values())}


def _checkpoint_digest(path: Path | None) -> str | None:
    if path is None:
        return None
    _require(path.is_file() and not path.is_symlink(), "protected_checkpoint_invalid")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run_parent(
    output_dir: Path,
    *,
    smoke: bool,
    protected_checkpoint: Path | None,
) -> int:
    _require(not output_dir.exists(), "output_exists")
    output_dir.mkdir(parents=True, exist_ok=False)
    cases = (
        tuple(case for case in FULL_CASES if case.name in SMOKE_CASE_NAMES)
        if smoke
        else FULL_CASES
    )
    checkpoint_before = _checkpoint_digest(protected_checkpoint)
    spill_before = _spill_roots()
    results: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(
        prefix="bifm-",
        dir=_pytest_temp_parent(),
    ) as temp:
        temp_root = Path(temp).resolve()
        for case_index, case in enumerate(cases):
            results[case.name] = _run_case(
                case,
                temp_root,
                case_index=case_index,
            )
    temp_cleanup = not temp_root.exists()
    evaluation = evaluate_results(results, cases)
    checkpoint_unchanged = checkpoint_before == _checkpoint_digest(protected_checkpoint)
    new_spill_residue_count = len(_spill_roots().difference(spill_before))
    checks = dict(evaluation["checks"])
    checks["temp_cleanup"] = temp_cleanup
    checks["spill_cleanup"] = new_spill_residue_count == 0
    checks["protected_checkpoint_unchanged"] = checkpoint_unchanged
    checks["evidence_authority_absent"] = _authority_entry_count(output_dir) == 0
    passed = all(checks.values())
    summary = {
        "schema": _SCHEMA,
        "mode": "smoke" if smoke else "full",
        "passed": passed,
        "checks": checks,
        "thresholds": {"max_case_wall_seconds": _MAX_CASE_WALL_SECONDS},
        "case_count": len(cases),
        "test_count": sum(case.expected_tests for case in cases),
        "new_spill_residue_count": new_spill_residue_count,
        "authority_entry_count": _authority_entry_count(output_dir),
        "protected_checkpoint_checked": protected_checkpoint is not None,
        "protected_checkpoint_unchanged": checkpoint_unchanged,
        "cases": results,
    }
    summary_path = output_dir / "publication-fault-summary.json"
    atomic_publish_bytes(
        summary_path,
        json.dumps(
            summary,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("ascii"),
    )
    _require(_authority_entry_count(output_dir) == 0, "summary_authority")
    print(
        json.dumps(
            {"schema": _SCHEMA, "passed": passed, "summary": str(summary_path)},
            ensure_ascii=True,
            sort_keys=True,
        )
    )
    return 0 if passed else 1


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true", help="required for a matrix run")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--mode", choices=("full", "smoke"), default="full")
    parser.add_argument("--protected-checkpoint", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        _require(args.execute, "explicit_execute_required")
        checkpoint = (
            args.protected_checkpoint.resolve() if args.protected_checkpoint else None
        )
        return _run_parent(
            args.output_dir.resolve(),
            smoke=args.mode == "smoke",
            protected_checkpoint=checkpoint,
        )
    except AcceptanceFailure as exc:
        print(f"publication fault acceptance failed: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print("publication fault acceptance failed: closed_internal_error", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
