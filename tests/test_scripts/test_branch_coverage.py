"""Contracts for deterministic, fail-closed branch-coverage sharding."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from coverage import CoverageData

from scripts import branch_coverage


def _nodeids() -> list[str]:
    ordinary = [f"tests/test_core/test_sample.py::test_case[{index}]" for index in range(96)]
    weighted = [
        f"tests/test_validation/test_detection_metrics.py::test_metric[{index}]"
        for index in range(12)
    ]
    weighted.extend(
        f"tests/test_scripts/test_heldout_governance_artifact.py::test_gate[{index}]"
        for index in range(8)
    )
    return ordinary + weighted


def _write_successful_results(plan_dir: Path, results_dir: Path) -> None:
    summary = branch_coverage.validate_plan(
        plan_dir,
        branch_coverage.DEFAULT_SHARD_COUNT,
    )
    results_dir.mkdir()
    for descriptor in summary["shards"]:
        index = descriptor["index"]
        coverage_path = results_dir / f".coverage.{index}"
        coverage_data = CoverageData(basename=str(coverage_path))
        coverage_data.add_arcs(
            {f"synthetic_shard_{index}.py": {(-1, 1), (1, -1)}}
        )
        coverage_data.write()
        ledger_path = results_dir / f"ledger-{index}.json"
        ledger_path.write_text(
            json.dumps(
                branch_coverage._expected_attestation(  # noqa: SLF001
                    plan_dir,
                    summary,
                    descriptor,
                ),
                separators=(",", ":"),
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        branch_coverage.finalize_shard(
            plan_dir,
            plan_dir / descriptor["manifest"],
            ledger_path,
            coverage_path,
            results_dir / f"receipt-{index}.json",
            summary["shard_count"],
            index,
        )
        ledger_path.unlink()


def test_weighted_plan_is_deterministic_exhaustive_and_disjoint() -> None:
    nodeids = _nodeids()

    first = branch_coverage.build_plan(nodeids, branch_coverage.DEFAULT_SHARD_COUNT)
    second = branch_coverage.build_plan(nodeids, branch_coverage.DEFAULT_SHARD_COUNT)

    assert first == second
    shards = first["shards"]
    flattened = [nodeid for shard in shards for nodeid in shard["nodeids"]]
    assert len(flattened) == len(nodeids)
    assert set(flattened) == set(nodeids)
    assert len(set(flattened)) == len(flattened)
    assert all(shard["nodeids"] for shard in shards)
    weights = [shard["estimated_weight"] for shard in shards]
    assert max(weights) - min(weights) <= 1


def test_plan_round_trip_authenticates_every_manifest(tmp_path: Path) -> None:
    plan_dir = tmp_path / "plan"
    written = branch_coverage.write_plan(
        plan_dir,
        _nodeids(),
        branch_coverage.DEFAULT_SHARD_COUNT,
    )

    loaded = branch_coverage.validate_plan(
        plan_dir,
        branch_coverage.DEFAULT_SHARD_COUNT,
    )

    assert loaded == written
    assert loaded["collection_count"] == len(_nodeids())
    assert {path.name for path in plan_dir.iterdir()} == {
        "plan.json",
        *(f"shard-{index}.json" for index in range(branch_coverage.DEFAULT_SHARD_COUNT)),
    }


def test_plan_validation_rejects_manifest_tampering(tmp_path: Path) -> None:
    plan_dir = tmp_path / "plan"
    branch_coverage.write_plan(
        plan_dir,
        _nodeids(),
        branch_coverage.DEFAULT_SHARD_COUNT,
    )
    manifest_path = plan_dir / "shard-0.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["nodeids"].pop()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="manifest digest mismatch"):
        branch_coverage.validate_plan(plan_dir, branch_coverage.DEFAULT_SHARD_COUNT)


def test_result_validation_requires_every_exact_coverage_receipt_pair(
    tmp_path: Path,
) -> None:
    plan_dir = tmp_path / "plan"
    results_dir = tmp_path / "results"
    branch_coverage.write_plan(
        plan_dir,
        _nodeids(),
        branch_coverage.DEFAULT_SHARD_COUNT,
    )
    _write_successful_results(plan_dir, results_dir)

    summary = branch_coverage.validate_results(
        plan_dir,
        results_dir,
        branch_coverage.DEFAULT_SHARD_COUNT,
    )

    assert summary["collection_count"] == len(_nodeids())
    (results_dir / "receipt-3.json").unlink()
    with pytest.raises(ValueError, match="incomplete or unexpected"):
        branch_coverage.validate_results(
            plan_dir,
            results_dir,
            branch_coverage.DEFAULT_SHARD_COUNT,
        )


def test_result_validation_rejects_wrong_receipt_identity(tmp_path: Path) -> None:
    plan_dir = tmp_path / "plan"
    results_dir = tmp_path / "results"
    branch_coverage.write_plan(
        plan_dir,
        _nodeids(),
        branch_coverage.DEFAULT_SHARD_COUNT,
    )
    _write_successful_results(plan_dir, results_dir)
    receipt_path = results_dir / "receipt-5.json"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    receipt["collection_count"] += 1
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    with pytest.raises(ValueError, match="shard 5 receipt mismatch"):
        branch_coverage.validate_results(
            plan_dir,
            results_dir,
            branch_coverage.DEFAULT_SHARD_COUNT,
        )


def test_result_validation_binds_receipt_to_coverage_bytes(tmp_path: Path) -> None:
    plan_dir = tmp_path / "plan"
    results_dir = tmp_path / "results"
    branch_coverage.write_plan(
        plan_dir,
        _nodeids(),
        branch_coverage.DEFAULT_SHARD_COUNT,
    )
    _write_successful_results(plan_dir, results_dir)
    with (results_dir / ".coverage.7").open("ab") as stream:
        stream.write(b"tampered")

    with pytest.raises(ValueError, match="shard 7 receipt mismatch"):
        branch_coverage.validate_results(
            plan_dir,
            results_dir,
            branch_coverage.DEFAULT_SHARD_COUNT,
        )


def test_node_fingerprints_have_unambiguous_framing() -> None:
    assert branch_coverage._digest_lines(["a\nb", "c"]) != (  # noqa: SLF001
        branch_coverage._digest_lines(["a", "b\nc"])  # noqa: SLF001
    )


def test_execution_ledger_waits_for_final_session_status(tmp_path: Path) -> None:
    ledger_path = tmp_path / "ledger.json"
    state = branch_coverage._ExecutionState(  # noqa: SLF001
        ledger_path=ledger_path,
        ledger={"sealed": True},
        expected_nodeids=("test_node",),
        completed_nodeids={"test_node"},
    )
    config = SimpleNamespace(
        _branch_coverage_execution=state,
        getoption=lambda _name: False,
    )
    session = SimpleNamespace(config=config, exitstatus=pytest.ExitCode.OK)
    hook = branch_coverage.pytest_sessionfinish(session, pytest.ExitCode.OK)

    next(hook)
    session.exitstatus = pytest.ExitCode.TESTS_FAILED
    with pytest.raises(StopIteration):
        next(hook)

    assert not ledger_path.exists()


@pytest.mark.parametrize("shard_count", [0, 1, 999])
def test_plan_rejects_invalid_shard_counts(shard_count: int) -> None:
    with pytest.raises(ValueError):
        branch_coverage.build_plan(_nodeids(), shard_count)
