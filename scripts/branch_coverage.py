"""Deterministic pytest sharding and branch-coverage artifact validation."""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
from collections.abc import Generator, Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import pytest
from coverage import CoverageData
from coverage.exceptions import CoverageException

PLAN_VERSION = 1
DEFAULT_SHARD_COUNT = 24
# Measured milliseconds: `files` is the mean of a file's ordinary tests, `tests` a long test's own
# time. Only the proportions matter. `record-durations` writes it from JUnit reports. Coverage
# slows a test that works in its own process about fourfold and one that waits for child processes
# hardly at all, so a run with coverage has its own times.
DURATIONS_PATH = Path(__file__).with_name("test_durations.json")
_PLAIN, _COVERED = "plain", "covered"
_UNMEASURED_MS = 100
_LONG_TEST_MS = 5000


def _digest_lines(values: Iterable[str]) -> str:
    return hashlib.sha256(_canonical_json(list(values))).hexdigest()


def _canonical_json(payload: object) -> bytes:
    return (
        json.dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode("utf-8")


def _read_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid branch-coverage JSON {path}: {error}") from error
    if not isinstance(payload, dict):
        raise ValueError(f"branch-coverage JSON must contain an object: {path}")
    return payload


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_canonical_json(payload))


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class _ExecutionState:
    ledger_path: Path
    ledger: dict[str, Any]
    expected_nodeids: tuple[str, ...]
    completed_nodeids: set[str] = field(default_factory=set)


@lru_cache(maxsize=2)
def _durations(run: str) -> tuple[dict[str, int], dict[str, int]]:
    recorded = _read_json(DURATIONS_PATH).get(run)
    if not isinstance(recorded, dict):
        raise ValueError(f"invalid test durations: {run}")
    for key in ("files", "tests"):
        entries = recorded.get(key)
        if not isinstance(entries, dict) or not all(
            type(milliseconds) is int and milliseconds > 0 for milliseconds in entries.values()
        ):
            raise ValueError(f"invalid test durations: {run} {key}")
    return recorded["files"], recorded["tests"]


def _estimated_weight(nodeid: str, run: str = _PLAIN) -> int:
    files, tests = _durations(run)
    normalized = nodeid.replace("\\", "/")
    return tests.get(normalized) or files.get(normalized.partition("::")[0], _UNMEASURED_MS)


def record_durations(
    root: Path, reports: Sequence[Path], output: Path, *, covered: bool = False,
) -> dict[str, dict[str, int]]:
    """Write the durations of one complete test run from its JUnit reports; keep the other run's."""

    measured: dict[str, dict[str, float]] = {}
    for report in reports:
        for case in ElementTree.parse(report).iter("testcase"):  # noqa: S314 - pytest's own report
            parts = case.get("classname", "").split(".")
            for length in range(len(parts), 0, -1):
                path = "/".join(parts[:length]) + ".py"
                if (root / path).is_file():
                    nodeid = "::".join([path, *parts[length:], case.get("name", "")])
                    measured.setdefault(path, {})[nodeid] = float(case.get("time") or 0) * 1000
                    break
    files: dict[str, int] = {}
    tests: dict[str, int] = {}
    for path, times in sorted(measured.items()):
        ordinary = [milliseconds for milliseconds in times.values() if milliseconds < _LONG_TEST_MS]
        if ordinary:
            files[path] = max(1, round(sum(ordinary) / len(ordinary)))
        tests.update({
            nodeid: round(milliseconds)
            for nodeid, milliseconds in sorted(times.items()) if milliseconds >= _LONG_TEST_MS
        })
    recorded = {"files": files, "tests": tests}
    runs = _read_json(output) if output.exists() else {}
    runs[_COVERED if covered else _PLAIN] = recorded
    output.write_text(json.dumps(runs, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return recorded


def build_plan(nodeids: Sequence[str], shard_count: int, *, covered: bool = False) -> dict[str, Any]:
    """Return a deterministic, exhaustive, disjoint weighted shard plan."""

    if shard_count < 2:
        raise ValueError("branch coverage requires at least two shards")
    ordered = tuple(nodeids)
    if not ordered:
        raise ValueError("cannot shard an empty pytest collection")
    if len(set(ordered)) != len(ordered):
        raise ValueError("pytest collection contains duplicate node IDs")
    if shard_count > len(ordered):
        raise ValueError("shard count exceeds collected test count")

    run = _COVERED if covered else _PLAIN
    weights = {nodeid: _estimated_weight(nodeid, run) for nodeid in ordered}
    buckets: list[list[str]] = [[] for _ in range(shard_count)]
    totals = [0] * shard_count
    queue = [(0, 0, index) for index in range(shard_count)]
    heapq.heapify(queue)
    for nodeid in sorted(ordered, key=lambda value: (-weights[value], value)):
        total, count, index = heapq.heappop(queue)
        weight = weights[nodeid]
        buckets[index].append(nodeid)
        totals[index] = total + weight
        heapq.heappush(queue, (total + weight, count + 1, index))

    collection_positions = {nodeid: index for index, nodeid in enumerate(ordered)}
    for bucket in buckets:
        bucket.sort(key=collection_positions.__getitem__)

    collection_sha256 = _digest_lines(ordered)
    collection_set_sha256 = _digest_lines(sorted(ordered))
    assignment_sha256 = _digest_lines(
        f"{index}\0{nodeid}"
        for index, bucket in enumerate(buckets)
        for nodeid in bucket
    )
    shards = [
        {
            "index": index,
            "count": len(bucket),
            "estimated_weight": totals[index],
            "nodeids_sha256": _digest_lines(bucket),
            "nodeids": bucket,
        }
        for index, bucket in enumerate(buckets)
    ]
    return {
        "version": PLAN_VERSION,
        "shard_count": shard_count,
        "collection_count": len(ordered),
        "collection_sha256": collection_sha256,
        "collection_set_sha256": collection_set_sha256,
        "assignment_sha256": assignment_sha256,
        "shards": shards,
    }


def write_plan(plan_dir: Path, nodeids: Sequence[str], shard_count: int) -> dict[str, Any]:
    """Write canonical per-shard manifests and their authenticated summary."""

    if plan_dir.exists() and any(plan_dir.iterdir()):
        raise ValueError(f"branch-coverage plan directory is not empty: {plan_dir}")
    plan = build_plan(nodeids, shard_count, covered=True)
    descriptors: list[dict[str, Any]] = []
    for shard in plan["shards"]:
        index = shard["index"]
        manifest = {
            "version": PLAN_VERSION,
            "shard_index": index,
            "shard_count": plan["shard_count"],
            "collection_count": plan["collection_count"],
            "collection_sha256": plan["collection_sha256"],
            "collection_set_sha256": plan["collection_set_sha256"],
            "assignment_sha256": plan["assignment_sha256"],
            "estimated_weight": shard["estimated_weight"],
            "nodeids_sha256": shard["nodeids_sha256"],
            "nodeids": shard["nodeids"],
        }
        manifest_name = f"shard-{index}.json"
        manifest_bytes = _canonical_json(manifest)
        path = plan_dir / manifest_name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(manifest_bytes)
        descriptors.append(
            {
                "index": index,
                "manifest": manifest_name,
                "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "count": shard["count"],
                "estimated_weight": shard["estimated_weight"],
                "nodeids_sha256": shard["nodeids_sha256"],
            }
        )
    summary = {
        key: plan[key]
        for key in (
            "version",
            "shard_count",
            "collection_count",
            "collection_sha256",
            "collection_set_sha256",
            "assignment_sha256",
        )
    }
    summary["shards"] = descriptors
    _write_json(plan_dir / "plan.json", summary)
    return summary


def _require_int(payload: dict[str, Any], key: str) -> int:
    value = payload.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"branch-coverage field {key!r} must be an integer")
    return value


def _require_string(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"branch-coverage field {key!r} must be a string")
    return value


def _load_manifest(path: Path) -> dict[str, Any]:
    manifest = _read_json(path)
    if _require_int(manifest, "version") != PLAN_VERSION:
        raise ValueError(f"unsupported branch-coverage manifest version: {path}")
    shard_count = _require_int(manifest, "shard_count")
    shard_index = _require_int(manifest, "shard_index")
    if shard_count < 2 or not 0 <= shard_index < shard_count:
        raise ValueError(f"invalid branch-coverage shard identity: {path}")
    nodeids = manifest.get("nodeids")
    if not isinstance(nodeids, list) or not nodeids or not all(
        isinstance(nodeid, str) and nodeid for nodeid in nodeids
    ):
        raise ValueError(f"invalid branch-coverage node IDs: {path}")
    if len(set(nodeids)) != len(nodeids):
        raise ValueError(f"duplicate branch-coverage node IDs: {path}")
    if _digest_lines(nodeids) != _require_string(manifest, "nodeids_sha256"):
        raise ValueError(f"branch-coverage node digest mismatch: {path}")
    _require_int(manifest, "collection_count")
    _require_int(manifest, "estimated_weight")
    for key in (
        "collection_sha256",
        "collection_set_sha256",
        "assignment_sha256",
    ):
        _require_string(manifest, key)
    return manifest


def validate_plan(plan_dir: Path, expected_shard_count: int) -> dict[str, Any]:
    """Validate exact manifests, their union, and their summary fingerprints."""

    summary = _read_json(plan_dir / "plan.json")
    if _require_int(summary, "version") != PLAN_VERSION:
        raise ValueError("unsupported branch-coverage plan version")
    if _require_int(summary, "shard_count") != expected_shard_count:
        raise ValueError("branch-coverage plan shard count mismatch")
    descriptors = summary.get("shards")
    if not isinstance(descriptors, list) or len(descriptors) != expected_shard_count:
        raise ValueError("branch-coverage plan has an invalid shard descriptor set")

    expected_names = {"plan.json"} | {
        f"shard-{index}.json" for index in range(expected_shard_count)
    }
    actual_entries = tuple(plan_dir.iterdir())
    actual_names = {path.name for path in actual_entries}
    if actual_names != expected_names or any(
        not path.is_file() or path.is_symlink() for path in actual_entries
    ):
        raise ValueError("branch-coverage plan files are incomplete or unexpected")

    all_nodeids: list[str] = []
    assignment_rows: list[str] = []
    for index, descriptor in enumerate(descriptors):
        if not isinstance(descriptor, dict) or _require_int(descriptor, "index") != index:
            raise ValueError("branch-coverage shard descriptors are not ordered")
        manifest_name = _require_string(descriptor, "manifest")
        if manifest_name != f"shard-{index}.json":
            raise ValueError("branch-coverage manifest name mismatch")
        manifest_path = plan_dir / manifest_name
        manifest_bytes = manifest_path.read_bytes()
        if hashlib.sha256(manifest_bytes).hexdigest() != _require_string(
            descriptor, "manifest_sha256"
        ):
            raise ValueError("branch-coverage manifest digest mismatch")
        manifest = _load_manifest(manifest_path)
        if manifest["shard_index"] != index:
            raise ValueError("branch-coverage manifest index mismatch")
        for key in (
            "shard_count",
            "collection_count",
            "collection_sha256",
            "collection_set_sha256",
            "assignment_sha256",
        ):
            if manifest[key] != summary[key]:
                raise ValueError(f"branch-coverage manifest {key} mismatch")
        if len(manifest["nodeids"]) != _require_int(descriptor, "count"):
            raise ValueError("branch-coverage manifest count mismatch")
        for key in ("estimated_weight", "nodeids_sha256"):
            if manifest[key] != descriptor.get(key):
                raise ValueError(f"branch-coverage descriptor {key} mismatch")
        all_nodeids.extend(manifest["nodeids"])
        assignment_rows.extend(f"{index}\0{nodeid}" for nodeid in manifest["nodeids"])

    if len(all_nodeids) != _require_int(summary, "collection_count"):
        raise ValueError("branch-coverage union count mismatch")
    if len(set(all_nodeids)) != len(all_nodeids):
        raise ValueError("branch-coverage shards overlap")
    if _digest_lines(sorted(all_nodeids)) != _require_string(
        summary, "collection_set_sha256"
    ):
        raise ValueError("branch-coverage union fingerprint mismatch")
    if _digest_lines(assignment_rows) != _require_string(summary, "assignment_sha256"):
        raise ValueError("branch-coverage assignment fingerprint mismatch")
    return summary


def _validated_shard(
    plan_dir: Path,
    manifest_path: Path,
    shard_count: int,
    shard_index: int,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    summary = validate_plan(plan_dir, shard_count)
    if not 0 <= shard_index < shard_count:
        raise ValueError("branch-coverage shard index is out of range")
    descriptor = summary["shards"][shard_index]
    expected_manifest = (plan_dir / descriptor["manifest"]).resolve()
    if manifest_path.resolve() != expected_manifest:
        raise ValueError("branch-coverage manifest is not owned by the trusted plan")
    manifest = _load_manifest(manifest_path)
    if manifest["shard_index"] != shard_index:
        raise ValueError("branch-coverage manifest does not match the expected shard")
    return summary, descriptor, manifest


def _expected_attestation(
    plan_dir: Path,
    summary: dict[str, Any],
    descriptor: dict[str, Any],
) -> dict[str, Any]:
    return {
        "version": PLAN_VERSION,
        "shard_index": descriptor["index"],
        "shard_count": summary["shard_count"],
        "collection_count": summary["collection_count"],
        "collection_sha256": summary["collection_sha256"],
        "assignment_sha256": summary["assignment_sha256"],
        "selected_count": descriptor["count"],
        "nodeids_sha256": descriptor["nodeids_sha256"],
        "manifest_sha256": descriptor["manifest_sha256"],
        "plan_sha256": _file_sha256(plan_dir / "plan.json"),
        "executed_count": descriptor["count"],
        "executed_nodeids_sha256": descriptor["nodeids_sha256"],
    }


def _coverage_attestation(path: Path) -> dict[str, Any]:
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"branch-coverage data is not a regular file: {path}")
    size = path.stat().st_size
    if size == 0:
        raise ValueError(f"branch-coverage data is empty: {path}")
    try:
        data = CoverageData(basename=str(path))
        data.read()
        branch_data = data.has_arcs()
        measured_file_count = len(data.measured_files())
    except (CoverageException, OSError) as error:
        raise ValueError(f"invalid branch-coverage database {path}: {error}") from error
    if not branch_data:
        raise ValueError(f"branch-coverage database has no branch data: {path}")
    if measured_file_count == 0:
        raise ValueError(f"branch-coverage database has no measured files: {path}")
    return {
        "coverage_sha256": _file_sha256(path),
        "coverage_size": size,
        "branch_data": True,
        "measured_file_count": measured_file_count,
    }


def finalize_shard(
    plan_dir: Path,
    manifest_path: Path,
    ledger_path: Path,
    coverage_path: Path,
    receipt_path: Path,
    shard_count: int,
    shard_index: int,
) -> dict[str, Any]:
    """Seal one successful pytest execution to its exact branch data file."""

    if receipt_path.exists():
        raise ValueError(f"branch-coverage receipt already exists: {receipt_path}")
    summary, descriptor, _manifest = _validated_shard(
        plan_dir,
        manifest_path,
        shard_count,
        shard_index,
    )
    expected = _expected_attestation(plan_dir, summary, descriptor)
    ledger = _read_json(ledger_path)
    if ledger != expected:
        raise ValueError(f"branch-coverage shard {shard_index} execution ledger mismatch")
    receipt = {**expected, **_coverage_attestation(coverage_path)}
    _write_json(receipt_path, receipt)
    return receipt


def validate_results(plan_dir: Path, results_dir: Path, shard_count: int) -> dict[str, Any]:
    """Fail closed unless every successful shard produced one exact result pair."""

    summary = validate_plan(plan_dir, shard_count)
    expected_names = {
        name
        for index in range(shard_count)
        for name in (f".coverage.{index}", f"receipt-{index}.json")
    }
    actual_entries = tuple(results_dir.iterdir())
    actual_names = {path.name for path in actual_entries}
    if actual_names != expected_names or any(
        not path.is_file() or path.is_symlink() for path in actual_entries
    ):
        raise ValueError("branch-coverage result files are incomplete or unexpected")

    descriptors = summary["shards"]
    for index in range(shard_count):
        coverage_path = results_dir / f".coverage.{index}"
        receipt = _read_json(results_dir / f"receipt-{index}.json")
        expected_receipt = {
            **_expected_attestation(plan_dir, summary, descriptors[index]),
            **_coverage_attestation(coverage_path),
        }
        if receipt != expected_receipt:
            raise ValueError(f"branch-coverage shard {index} receipt mismatch")
    return summary


def _select_test_shard(config: pytest.Config, items: list[pytest.Item], value: str) -> None:
    """Keep part `index/count` of the collection; every part of the same tests uses the same plan."""

    index_text, separator, count_text = value.partition("/")
    if not (separator and index_text.isascii() and index_text.isdigit() and count_text.isascii() and count_text.isdigit()):
        raise pytest.UsageError("--test-shard needs INDEX/COUNT, such as 0/12")
    index, count = int(index_text), int(count_text)
    if index >= count:
        raise pytest.UsageError("--test-shard index must be below its count")
    try:
        plan = build_plan(tuple(item.nodeid for item in items), count)
    except ValueError as error:
        raise pytest.UsageError(str(error)) from error
    selected_nodeids = set(plan["shards"][index]["nodeids"])
    deselected = [item for item in items if item.nodeid not in selected_nodeids]
    items[:] = [item for item in items if item.nodeid in selected_nodeids]
    config.hook.pytest_deselected(items=deselected)
    config._test_shard_summary = (  # type: ignore[attr-defined]
        f"test shard {value}: {len(items)} of {plan['collection_count']} tests, "
        f"collection {plan['collection_set_sha256']}"
    )


def pytest_report_collectionfinish(config: pytest.Config) -> list[str]:
    summary = getattr(config, "_test_shard_summary", None)
    return [summary] if summary else []


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("branch-coverage")
    group.addoption("--test-shard", metavar="INDEX/COUNT")
    group.addoption("--branch-coverage-plan-dir")
    group.addoption("--branch-coverage-manifest")
    group.addoption("--branch-coverage-ledger")
    group.addoption("--branch-coverage-shard-index", type=int)
    group.addoption(
        "--branch-coverage-shard-count",
        type=int,
        default=DEFAULT_SHARD_COUNT,
    )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    plan_dir_value = config.getoption("--branch-coverage-plan-dir")
    manifest_value = config.getoption("--branch-coverage-manifest")
    ledger_value = config.getoption("--branch-coverage-ledger")
    shard_index = config.getoption("--branch-coverage-shard-index")
    test_shard = config.getoption("--test-shard")
    if test_shard is not None:
        if plan_dir_value or manifest_value or ledger_value:
            raise pytest.UsageError("--test-shard runs without a branch-coverage plan")
        _select_test_shard(config, items, test_shard)
        return
    if ledger_value and not manifest_value:
        raise pytest.UsageError("branch-coverage ledgers require a shard manifest")
    numprocesses = config.getoption("numprocesses", default=None)
    if manifest_value and numprocesses not in (None, 0, "0"):
        raise pytest.UsageError("branch-coverage manifests do not support xdist")

    nodeids = tuple(item.nodeid for item in items)
    if plan_dir_value and not manifest_value:
        if not config.getoption("collectonly"):
            raise pytest.UsageError("branch-coverage planning requires --collect-only")
        write_plan(
            Path(plan_dir_value),
            nodeids,
            config.getoption("--branch-coverage-shard-count"),
        )
        return
    if not manifest_value:
        return
    if not plan_dir_value or shard_index is None:
        raise pytest.UsageError(
            "branch-coverage execution requires a trusted plan and shard index"
        )
    if not config.getoption("collectonly") and not ledger_value:
        raise pytest.UsageError("branch-coverage execution requires an execution ledger")
    if ledger_value and Path(ledger_value).exists():
        raise pytest.UsageError("branch-coverage execution ledger already exists")

    manifest_path = Path(manifest_value)
    try:
        summary, descriptor, manifest = _validated_shard(
            Path(plan_dir_value),
            manifest_path,
            config.getoption("--branch-coverage-shard-count"),
            shard_index,
        )
    except (OSError, ValueError) as error:
        raise pytest.UsageError(str(error)) from error
    if len(nodeids) != manifest["collection_count"]:
        raise pytest.UsageError("branch-coverage collection count changed after planning")
    if _digest_lines(nodeids) != manifest["collection_sha256"]:
        raise pytest.UsageError("branch-coverage ordered collection changed after planning")
    if _digest_lines(sorted(nodeids)) != manifest["collection_set_sha256"]:
        raise pytest.UsageError("branch-coverage collection set changed after planning")

    selected_nodeids = set(manifest["nodeids"])
    selected = [item for item in items if item.nodeid in selected_nodeids]
    deselected = [item for item in items if item.nodeid not in selected_nodeids]
    if len(selected) != len(selected_nodeids):
        raise pytest.UsageError("branch-coverage manifest contains missing test nodes")
    selected_in_order = tuple(item.nodeid for item in selected)
    if _digest_lines(selected_in_order) != manifest["nodeids_sha256"]:
        raise pytest.UsageError("branch-coverage selected-node fingerprint mismatch")
    items[:] = selected
    if deselected:
        config.hook.pytest_deselected(items=deselected)

    if ledger_value and not config.getoption("collectonly"):
        config._branch_coverage_execution = _ExecutionState(  # type: ignore[attr-defined]
            ledger_path=Path(ledger_value),
            ledger=_expected_attestation(Path(plan_dir_value), summary, descriptor),
            expected_nodeids=selected_in_order,
        )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
    call: pytest.CallInfo[None],
) -> Generator[None, Any, None]:
    outcome = yield
    report = outcome.get_result()
    state = getattr(item.config, "_branch_coverage_execution", None)
    if state is None:
        return
    if report.when == "call" or (report.when == "setup" and not report.passed):
        state.completed_nodeids.add(item.nodeid)


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_sessionfinish(
    session: pytest.Session,
    exitstatus: int | pytest.ExitCode,
) -> Generator[None, Any, None]:
    del exitstatus
    yield
    state = getattr(session.config, "_branch_coverage_execution", None)
    if state is None or session.config.getoption("collectonly"):
        return
    if int(session.exitstatus) != int(pytest.ExitCode.OK):
        return
    if state.completed_nodeids != set(state.expected_nodeids):
        session.exitstatus = pytest.ExitCode.INTERNAL_ERROR
        return
    _write_json(state.ledger_path, state.ledger)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate-results")
    validate.add_argument("--plan-dir", type=Path, required=True)
    validate.add_argument("--results-dir", type=Path, required=True)
    validate.add_argument("--shard-count", type=int, default=DEFAULT_SHARD_COUNT)
    finalize = subparsers.add_parser("finalize-shard")
    finalize.add_argument("--plan-dir", type=Path, required=True)
    finalize.add_argument("--manifest", type=Path, required=True)
    finalize.add_argument("--ledger", type=Path, required=True)
    finalize.add_argument("--coverage-file", type=Path, required=True)
    finalize.add_argument("--receipt", type=Path, required=True)
    finalize.add_argument("--shard-count", type=int, default=DEFAULT_SHARD_COUNT)
    finalize.add_argument("--shard-index", type=int, required=True)
    record = subparsers.add_parser("record-durations")
    record.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    record.add_argument("--output", type=Path, default=DURATIONS_PATH)
    record.add_argument("--covered", action="store_true", help="the run measured coverage")
    record.add_argument("reports", type=Path, nargs="+", help="JUnit reports of one complete test run")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "finalize-shard":
            receipt = finalize_shard(
                args.plan_dir,
                args.manifest,
                args.ledger,
                args.coverage_file,
                args.receipt,
                args.shard_count,
                args.shard_index,
            )
            print(json.dumps(receipt, sort_keys=True))
            return 0
        if args.command == "record-durations":
            recorded = record_durations(args.root, args.reports, args.output, covered=args.covered)
            print(json.dumps({key: len(entries) for key, entries in recorded.items()}, sort_keys=True))
            return 0
        if args.command != "validate-results":
            raise AssertionError(f"unexpected command: {args.command}")
        summary = validate_results(args.plan_dir, args.results_dir, args.shard_count)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
    print(
        json.dumps(
            {
                "collection_count": summary["collection_count"],
                "collection_sha256": summary["collection_sha256"],
                "shard_count": summary["shard_count"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
