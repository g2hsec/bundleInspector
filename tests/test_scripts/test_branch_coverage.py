"""Contracts for deterministic, fail-closed branch-coverage sharding."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from coverage import CoverageData

from scripts import branch_coverage

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def durations(monkeypatch: pytest.MonkeyPatch) -> None:
    files = {
        "tests/test_core/test_sample.py": 1,
        "tests/test_validation/test_detection_metrics.py": 24,
        "tests/test_scripts/test_heldout_governance_artifact.py": 48,
    }
    monkeypatch.setattr(branch_coverage, "_durations", lambda _run: (files, {}))


def _nodeids() -> list[str]:
    ordinary = [f"tests/test_core/test_sample.py::test_case[{index}]" for index in range(480)]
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


def test_a_long_test_counts_with_its_own_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        branch_coverage, "_durations", lambda _run: ({"tests/test_a.py": 7}, {"tests/test_a.py::test_long[x]": 9000}),
    )
    weigh = branch_coverage._estimated_weight  # noqa: SLF001
    assert weigh("tests/test_a.py::test_long[x]") == weigh("tests\\test_a.py::test_long[x]") == 9000
    assert weigh("tests/test_a.py::test_short") == 7
    assert weigh("tests/test_new.py::test_short") == 100


def test_only_the_branch_coverage_plan_uses_the_times_measured_with_coverage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    times = {"plain": {"tests/test_a.py": 10, "tests/test_b.py": 10}, "covered": {"tests/test_a.py": 30, "tests/test_b.py": 10}}
    monkeypatch.setattr(branch_coverage, "_durations", lambda run: (times[run], {}))
    nodeids = ["tests/test_a.py::test_slow_with_coverage", *(f"tests/test_b.py::test_{index}" for index in range(3))]
    ordinary = branch_coverage.build_plan(nodeids, 2)["shards"]
    assert [part["estimated_weight"] for part in ordinary] == [20, 20]
    written = branch_coverage.write_plan(tmp_path / "plan", nodeids, 2)["shards"]
    assert [part["estimated_weight"] for part in written] == [30, 30]
    assert [part["count"] for part in written] == [1, 3]


def test_durations_are_recorded_from_a_complete_run(tmp_path: Path) -> None:
    (tmp_path / "tests/part").mkdir(parents=True)
    (tmp_path / "tests/part/test_a.py").touch()
    report = tmp_path / "report.xml"
    report.write_text(
        '<testsuites><testsuite>'
        '<testcase classname="tests.part.test_a" name="test_one" time="0.010" />'
        '<testcase classname="tests.part.test_a.TestGroup" name="test_two[a.b::c]" time="0.030" />'
        '<testcase classname="tests.part.test_a.TestGroup" name="test_long[a.b::c]" time="7.5" />'
        '<testcase classname="tests.part.test_gone" name="test_one" time="3" />'
        '</testsuite></testsuites>', encoding="utf-8",
    )
    output = tmp_path / "durations.json"
    record = ["record-durations", "--root", str(tmp_path), "--output", str(output)]
    assert branch_coverage.main([*record, str(report)]) == 0
    plain = {
        "files": {"tests/part/test_a.py": 20},
        "tests": {"tests/part/test_a.py::TestGroup::test_long[a.b::c]": 7500},
    }
    assert json.loads(output.read_text(encoding="utf-8")) == {"plain": plain}
    report.write_text(report.read_text(encoding="utf-8").replace("7.5", "30"), encoding="utf-8")
    assert branch_coverage.main([*record, "--covered", str(report)]) == 0
    covered = {**plain, "tests": {"tests/part/test_a.py::TestGroup::test_long[a.b::c]": 30000}}
    assert json.loads(output.read_text(encoding="utf-8")) == {"plain": plain, "covered": covered}


def test_committed_durations_describe_the_test_files() -> None:
    runs = json.loads(branch_coverage.DURATIONS_PATH.read_text(encoding="utf-8"))
    assert set(runs) == {"plain", "covered"}
    present = {path.relative_to(REPO_ROOT).as_posix() for path in (REPO_ROOT / "tests").rglob("test_*.py")}
    # A new file counts with a default; a run whose times are mostly unknown is split at random.
    for recorded in runs.values():
        assert len(present & set(recorded["files"])) >= 0.8 * len(present)
        assert all(type(value) is int and value > 0 for part in recorded.values() for value in part.values())


def _collect(directory: Path, *options: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "-o", "addopts=",
         "-p", "scripts.branch_coverage", "--rootdir", str(directory), *options, str(directory)],
        cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8", timeout=120,
    )


def test_the_parts_of_a_test_run_are_exhaustive_and_disjoint(tmp_path: Path) -> None:
    (tmp_path / "test_many.py").write_text(
        "import pytest\n@pytest.mark.parametrize('n', range(11))\ndef test_n(n): pass\n", encoding="utf-8",
    )
    parts = [_collect(tmp_path, f"--test-shard={index}/3") for index in range(3)]
    assert [part.returncode for part in parts] == [0, 0, 0], parts
    selected = [
        {line for line in part.stdout.splitlines() if "::" in line and not line.startswith("test shard")}
        for part in parts
    ]
    assert sorted(map(len, selected)) == [3, 4, 4] and len(set.union(*selected)) == 11
    summaries = [line for part in parts for line in part.stdout.splitlines() if line.startswith("test shard")]
    assert len(summaries) == 3 and len({line.rpartition(" ")[2] for line in summaries}) == 1


@pytest.mark.parametrize("value", ["3/3", "1", "a/3", "-1/3", "0/1", "0/50"])
def test_an_unusable_part_is_refused(tmp_path: Path, value: str) -> None:
    (tmp_path / "test_two.py").write_text("def test_a(): pass\ndef test_b(): pass\n", encoding="utf-8")
    assert _collect(tmp_path, f"--test-shard={value}").returncode == pytest.ExitCode.USAGE_ERROR
