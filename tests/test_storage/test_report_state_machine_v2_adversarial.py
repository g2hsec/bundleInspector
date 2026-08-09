from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import BinaryIO, Literal

import pytest

from bundleInspector.storage import atomic as atomic_module
from bundleInspector.storage import finding_store as finding_store_module
from bundleInspector.storage import job_repository as job_repository_module
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    AtomicFileTransaction,
    UnsafePathError,
)
from bundleInspector.storage.finding_store import (
    MAX_PENDING_LEGACY_BYTES,
    MAX_PENDING_LEGACY_REPORTS,
    MAX_PENDING_MANIFEST_CANONICAL_BYTES,
    MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES,
    MAX_REPORT_DIRECTORY_ENTRIES,
    MAX_REPORT_KEY_STATE_BYTES,
    MAX_STORED_REPORT_BYTES,
    REPORT_HEAD_PREFIX,
    FindingStore,
    ReportCommitHead,
    ReportHeadIntegrityError,
    decode_report_head,
    encode_latest_report_head,
    encode_report_commit_head,
    latest_report_head_path,
    load_existing_report_head_key,
    read_authenticated_report_head,
    read_authenticated_report_snapshot,
    report_commit_head_path,
)
from bundleInspector.storage.job_repository import JobRepository
from bundleInspector.storage.models import Report

_JOB_ID = "state-machine-job"
_PRINCIPAL = "state-machine-owner"
_STATE_NAME = ".report-head-key"
_STAGE_PREFIX = ".report-stage-"
_STAGE_SUFFIX = ".payload"
_STATE_LIMIT_BYTES = 4 * 1024

_WriteBoundary = Literal["pending", "stage", "active", "stable", "exact", "latest"]
_FaultTiming = Literal["before", "after"]

_Writer = Callable[[BinaryIO], None]
_Replace = Callable[[Path, _Writer], None]


def _make_file_symlink_or_reparse(
    link: Path,
    target: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Literal["symlink", "simulated-reparse"]:
    try:
        os.symlink(target, link)
    except OSError as symlink_error:
        if (
            os.name != "nt"
            or getattr(symlink_error, "winerror", None) != 1314
        ):
            raise AssertionError("file symlink creation failed") from symlink_error
        link.write_bytes(target.read_bytes())
        original_lstat = atomic_module.os.lstat

        def mark_reparse(path: Path) -> os.stat_result | SimpleNamespace:
            metadata = original_lstat(path)
            if Path(path) == link:
                return SimpleNamespace(
                    st_mode=metadata.st_mode,
                    st_nlink=metadata.st_nlink,
                    st_file_attributes=(
                        getattr(metadata, "st_file_attributes", 0) | 0x400
                    ),
                )
            return metadata

        monkeypatch.setattr(atomic_module.os, "lstat", mark_reparse)
        return "simulated-reparse"
    return "symlink"


def _owned_uninitialized_store(
    tmp_path: Path,
    *,
    job_id: str = _JOB_ID,
) -> tuple[JobRepository, Path, FindingStore]:
    repository = JobRepository(tmp_path)
    repository.register_owner(job_id, _PRINCIPAL)
    job_path = tmp_path / job_id
    store = FindingStore(job_path)
    assert not (job_path / _STATE_NAME).exists()
    return repository, job_path, store


def _report_path(job_path: Path, report_id: str) -> Path:
    return job_path / "reports" / f"{report_id}.json"


def _stage_paths(job_path: Path) -> list[Path]:
    return sorted(
        path
        for path in (job_path / "reports").iterdir()
        if path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
    )


def _file_snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _provision_report_transaction_lock(job_path: Path) -> None:
    with atomic_module.atomic_file_transaction(
        finding_store_module.report_transaction_path(job_path),
        include_parent_directory=True,
    ):
        pass


def _create_atomic_temp(target: Path, payload: bytes) -> Path:
    descriptor, name = tempfile.mkstemp(
        prefix=f"{target.name}.",
        suffix=".tmp",
        dir=target.parent,
    )
    os.close(descriptor)
    path = Path(name)
    path.write_bytes(payload)
    return path


def _replace_first_size_bytes_with_exponent(payload: bytes) -> bytes:
    marker = b'"size_bytes":'
    start = payload.find(marker)
    assert start >= 0
    value_start = start + len(marker)
    value_end = value_start
    while value_end < len(payload) and payload[value_end : value_end + 1].isdigit():
        value_end += 1
    assert value_end > value_start
    return payload[:value_start] + b"1e9999" + payload[value_end:]


def _write_genuine_legacy(
    job_path: Path,
    report: Report,
    *,
    mtime_ns: int | None = None,
) -> Path:
    path = _report_path(job_path, report.id)
    path.write_text(report.model_dump_json(), encoding="utf-8")
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


def _install_replace_failure(
    monkeypatch: pytest.MonkeyPatch,
    predicate: Callable[[Path], bool],
    *,
    message: str,
) -> tuple[_Replace, list[Path]]:
    original: _Replace = atomic_module._replace_with_writer
    observed: list[Path] = []

    def fail_selected(path: Path, writer: _Writer) -> None:
        if predicate(path):
            observed.append(path)
            raise OSError(message)
        original(path, writer)

    monkeypatch.setattr(atomic_module, "_replace_with_writer", fail_selected)
    return original, observed


async def _interrupt_first_commit_before_active(
    monkeypatch: pytest.MonkeyPatch,
    store: FindingStore,
    job_path: Path,
    candidate: Report,
) -> Path:
    state_path = job_path / _STATE_NAME
    state_replacements = 0
    original: _Replace = atomic_module._replace_with_writer

    def fail_active_state(path: Path, writer: _Writer) -> None:
        nonlocal state_replacements
        if path == state_path:
            state_replacements += 1
            if state_replacements == 2:
                raise OSError("forced first ACTIVE state failure")
        original(path, writer)

    monkeypatch.setattr(atomic_module, "_replace_with_writer", fail_active_state)
    with pytest.raises(OSError, match="ACTIVE"):
        await store.store_report(candidate)
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original)

    stages = _stage_paths(job_path)
    assert state_replacements == 2
    assert len(stages) == 1
    assert stages[0].suffix != ".json"
    return stages[0]


async def _interrupt_after_active_before_stable(
    monkeypatch: pytest.MonkeyPatch,
    store: FindingStore,
    job_path: Path,
    candidate: Report,
) -> Path:
    stable_path = _report_path(job_path, candidate.id)
    original, observed = _install_replace_failure(
        monkeypatch,
        lambda path: path == stable_path,
        message="forced stable projection failure",
    )
    with pytest.raises(OSError, match="stable projection"):
        await store.store_report(candidate)
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original)

    stages = _stage_paths(job_path)
    assert observed == [stable_path]
    assert len(stages) == 1
    return stages[0]


def _historical_head(
    *,
    key: bytes,
    job_id: str,
    report_id: str,
    sequence: int,
    payload: bytes,
) -> tuple[ReportCommitHead, bytes]:
    unsigned = ReportCommitHead(
        job_id=job_id,
        report_id=report_id,
        sequence=sequence,
        commit_nonce=f"{sequence:064x}",
        size_bytes=len(payload),
        content_sha256=hashlib.sha256(payload).hexdigest(),
        authentication="",
    )
    encoded = encode_report_commit_head(unsigned, key=key)
    authenticated = decode_report_head(
        encoded,
        key=key,
        expected_job_id=job_id,
        expected_report_id=report_id,
        latest=False,
    )
    return authenticated, encoded


def _make_stale_historical_job(
    tmp_path: Path,
) -> tuple[JobRepository, Path, FindingStore, dict[str, ReportCommitHead]]:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    key = b"h" * 32
    heads: dict[str, ReportCommitHead] = {}
    encoded_heads: dict[str, bytes] = {}
    for report_id, sequence in (("a", 1), ("b", 2)):
        report = Report(
            id=report_id,
            job_id=_JOB_ID,
            seed_urls=[f"https://{report_id}.example.test/"],
        )
        payload = report.model_dump_json().encode("utf-8")
        _report_path(job_path, report_id).write_bytes(payload)
        head, encoded = _historical_head(
            key=key,
            job_id=_JOB_ID,
            report_id=report_id,
            sequence=sequence,
            payload=payload,
        )
        heads[report_id] = head
        encoded_heads[report_id] = encoded
        (job_path / "reports" / f".report-head.{report_id}").write_bytes(encoded)
    (job_path / _STATE_NAME).write_bytes(key)
    (job_path / "reports" / ".latest-report-head").write_bytes(
        encode_latest_report_head(heads["a"], key=key)
    )
    return repository, job_path, store, heads


async def _active_two_report_history(
    tmp_path: Path,
) -> tuple[JobRepository, Path, FindingStore, bytes, ReportCommitHead]:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(
        Report(
            id="a",
            job_id=_JOB_ID,
            seed_urls=["https://a.example.test/"],
        )
    )
    await store.store_report(
        Report(
            id="b",
            job_id=_JOB_ID,
            seed_urls=["https://b.example.test/"],
        )
    )
    key = load_existing_report_head_key(job_path)
    canonical = read_authenticated_report_head(
        job_path,
        None,
        expected_job_id=_JOB_ID,
    )
    assert key is not None
    assert canonical is not None and canonical.report_id == "b" and canonical.sequence == 2
    return repository, job_path, store, key, canonical


def _derived_head_path(job_path: Path, target: Literal["exact", "latest"]) -> Path:
    if target == "exact":
        return report_commit_head_path(job_path, "b")
    return latest_report_head_path(job_path)


def _write_derived_b_head(
    job_path: Path,
    *,
    key: bytes,
    sequence: int,
    target: Literal["exact", "latest"],
) -> ReportCommitHead:
    payload = _report_path(job_path, "b").read_bytes()
    head, encoded_exact = _historical_head(
        key=key,
        job_id=_JOB_ID,
        report_id="b",
        sequence=sequence,
        payload=payload,
    )
    encoded = encoded_exact if target == "exact" else encode_latest_report_head(head, key=key)
    _derived_head_path(job_path, target).write_bytes(encoded)
    return head


def _write_foreign_a_head(
    job_path: Path,
    *,
    key: bytes,
    sequence: int,
) -> ReportCommitHead:
    payload = _report_path(job_path, "a").read_bytes()
    head, encoded = _historical_head(
        key=key,
        job_id=_JOB_ID,
        report_id="a",
        sequence=sequence,
        payload=payload,
    )
    report_commit_head_path(job_path, "a").write_bytes(encoded)
    return head


def _install_atomic_write_fault(
    monkeypatch: pytest.MonkeyPatch,
    job_path: Path,
    *,
    report_id: str,
    boundary: _WriteBoundary,
    timing: _FaultTiming,
) -> tuple[_Replace, list[Path]]:
    original: _Replace = atomic_module._replace_with_writer
    state_path = job_path / _STATE_NAME
    state_replacements = 0
    observed: list[Path] = []

    def selected(path: Path) -> bool:
        nonlocal state_replacements
        if path == state_path:
            state_replacements += 1
            if boundary == "pending":
                return state_replacements == 1
            if boundary == "active":
                return state_replacements == 2
        if boundary == "stage":
            return path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
        if boundary == "stable":
            return path == _report_path(job_path, report_id)
        if boundary == "exact":
            return path == report_commit_head_path(job_path, report_id)
        if boundary == "latest":
            return path == latest_report_head_path(job_path)
        return False

    def fail_selected(path: Path, writer: _Writer) -> None:
        if not selected(path):
            original(path, writer)
            return
        observed.append(path)
        if timing == "after":
            original(path, writer)
        raise AtomicCommitError(
            path,
            operation="replace",
            cause=OSError(f"forced {timing} {boundary} replacement"),
        )

    monkeypatch.setattr(atomic_module, "_replace_with_writer", fail_selected)
    return original, observed


def _manifest_canonical_size(paths: list[Path]) -> int:
    encoded_entries: list[bytes] = []
    for path in sorted(paths, key=lambda item: item.name):
        payload = path.read_bytes()
        metadata = path.stat()
        encoded_entries.append(
            finding_store_module._canonical_record(
                {
                    "report_id": path.stem,
                    "size_bytes": len(payload),
                    "content_sha256": hashlib.sha256(payload).hexdigest(),
                    "mtime_ns": metadata.st_mtime_ns,
                }
            )
        )
    return len(b'{"entries":[' + b",".join(encoded_entries) + b"]}")


@pytest.mark.asyncio
async def test_genuine_never_authenticated_legacy_remains_visible_without_generation(
    tmp_path: Path,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(
        id="legacy",
        job_id=_JOB_ID,
        seed_urls=["https://legacy.example.test/"],
    )
    _write_genuine_legacy(job_path, legacy)

    assert not (job_path / _STATE_NAME).exists()
    assert not list((job_path / "reports").glob(".report-head.*"))
    assert _stage_paths(job_path) == []
    direct = await store.get_report(legacy.id)
    latest = await store.get_latest_report()
    through_repository = await repository.get_report(
        _JOB_ID,
        _PRINCIPAL,
        legacy.id,
    )
    assert direct is not None and direct.seed_urls == legacy.seed_urls
    assert latest is not None and latest.id == legacy.id
    assert through_repository is not None and through_repository.id == legacy.id
    assert await store.list_reports() == [legacy.id]
    assert await repository.list_report_ids(_JOB_ID, _PRINCIPAL) == [legacy.id]
    assert await repository.get_report_snapshot(
        _JOB_ID,
        _PRINCIPAL,
        legacy.id,
    ) is None
    assert await repository.get_report_generation(
        _JOB_ID,
        _PRINCIPAL,
        legacy.id,
    ) is None


@pytest.mark.asyncio
async def test_pending_missing_candidate_stage_preserves_verified_legacy_visibility(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(
        id="legacy",
        job_id=_JOB_ID,
        seed_urls=["https://legacy.example.test/"],
    )
    legacy_path = _write_genuine_legacy(job_path, legacy)
    legacy_payload = legacy_path.read_bytes()
    candidate = Report(
        id="candidate",
        job_id=_JOB_ID,
        seed_urls=["https://candidate.example.test/"],
    )
    stage_path = await _interrupt_first_commit_before_active(
        monkeypatch,
        store,
        job_path,
        candidate,
    )
    stage_path.unlink()

    restarted = FindingStore(job_path)
    direct = await restarted.get_report(legacy.id)
    latest = await restarted.get_latest_report()
    through_repository = await repository.get_report(
        _JOB_ID,
        _PRINCIPAL,
        legacy.id,
    )
    assert legacy_path.read_bytes() == legacy_payload
    assert direct is not None and direct.seed_urls == legacy.seed_urls
    assert latest is not None and latest.id == legacy.id
    assert through_repository is not None and through_repository.id == legacy.id
    assert await restarted.get_report(candidate.id) is None
    assert await repository.get_report(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    ) is None
    assert await restarted.list_reports() == [legacy.id]
    assert await repository.list_report_ids(_JOB_ID, _PRINCIPAL) == [legacy.id]
    assert await repository.get_report_snapshot(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    ) is None
    assert await repository.get_report_generation(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    ) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("residue", ["exact", "latest"])
@pytest.mark.parametrize(
    "surface",
    [
        "head",
        "snapshot",
        "store-exact",
        "store-latest",
        "generation",
        "list",
        "repository",
        "writer",
    ],
)
async def test_pending_semantic_projection_fails_closed_before_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    residue: Literal["exact", "latest"],
    surface: Literal[
        "head",
        "snapshot",
        "store-exact",
        "store-latest",
        "generation",
        "list",
        "repository",
        "writer",
    ],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(id="legacy", job_id=_JOB_ID)
    _write_genuine_legacy(job_path, legacy)
    candidate = Report(id="oldcandidate", job_id=_JOB_ID)
    await _interrupt_first_commit_before_active(
        monkeypatch,
        store,
        job_path,
        candidate,
    )
    state = finding_store_module._decode_report_head_key_state(
        (job_path / _STATE_NAME).read_bytes(),
        expected_job_id=_JOB_ID,
    )
    assert state.phase == "pending" and state.head is not None
    if residue == "exact":
        report_commit_head_path(job_path, candidate.id).write_bytes(
            encode_report_commit_head(state.head, key=state.key)
        )
    else:
        latest_report_head_path(job_path).write_bytes(
            encode_latest_report_head(state.head, key=state.key)
        )
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="pending|exact|HEAD|projection"):
        if surface == "head":
            read_authenticated_report_head(
                job_path,
                None,
                expected_job_id=_JOB_ID,
            )
        elif surface == "snapshot":
            read_authenticated_report_snapshot(
                job_path,
                None,
                expected_job_id=_JOB_ID,
            )
        elif surface == "store-exact":
            await FindingStore(job_path).get_report(legacy.id)
        elif surface == "store-latest":
            await FindingStore(job_path).get_latest_report()
        elif surface == "generation":
            await repository.get_report_generation(_JOB_ID, _PRINCIPAL)
        elif surface == "list":
            await FindingStore(job_path).list_reports()
        elif surface == "repository":
            await repository.get_report(_JOB_ID, _PRINCIPAL, legacy.id)
        else:
            await FindingStore(job_path).store_report(
                Report(id="different", job_id=_JOB_ID)
            )

    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
async def test_pending_complete_exact_temp_remains_nonsemantic_and_cleanup_eligible(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(id="legacy", job_id=_JOB_ID)
    _write_genuine_legacy(job_path, legacy)
    candidate = Report(id="oldcandidate", job_id=_JOB_ID)
    await _interrupt_first_commit_before_active(
        monkeypatch,
        store,
        job_path,
        candidate,
    )
    state = finding_store_module._decode_report_head_key_state(
        (job_path / _STATE_NAME).read_bytes(),
        expected_job_id=_JOB_ID,
    )
    assert state.phase == "pending" and state.head is not None
    exact_path = report_commit_head_path(job_path, candidate.id)
    temporary = _create_atomic_temp(
        exact_path,
        encode_report_commit_head(state.head, key=state.key),
    )

    visible = await FindingStore(job_path).get_latest_report()
    assert visible is not None and visible.id == legacy.id
    assert temporary.is_file()

    await FindingStore(job_path).store_report(Report(id="different", job_id=_JOB_ID))

    assert not temporary.exists()
    latest = await FindingStore(job_path).get_latest_report()
    assert latest is not None and latest.id == "different"


@pytest.mark.asyncio
async def test_hidden_stage_fault_is_selected_by_both_prefix_and_suffix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(
        id="legacy",
        job_id=_JOB_ID,
        seed_urls=["https://legacy.example.test/"],
    )
    _write_genuine_legacy(job_path, legacy)
    candidate = Report(id="candidate", job_id=_JOB_ID)
    original, observed = _install_replace_failure(
        monkeypatch,
        lambda path: (
            path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
        ),
        message="forced hidden stage failure",
    )

    with pytest.raises(OSError, match="hidden stage"):
        await store.store_report(candidate)
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original)

    assert len(observed) == 1
    assert observed[0].parent == job_path / "reports"
    assert observed[0].suffix == _STAGE_SUFFIX
    nonce = observed[0].name.removeprefix(_STAGE_PREFIX).removesuffix(_STAGE_SUFFIX)
    assert len(nonce) == 64
    assert all(character in "0123456789abcdef" for character in nonce)
    assert (job_path / _STATE_NAME).is_file()
    assert _stage_paths(job_path) == []
    assert not _report_path(job_path, candidate.id).exists()

    restarted = FindingStore(job_path)
    visible = await restarted.get_report(legacy.id)
    latest = await restarted.get_latest_report()
    assert visible is not None and visible.id == legacy.id
    assert latest is not None and latest.id == legacy.id
    assert await restarted.get_report(candidate.id) is None
    assert await restarted.list_reports() == [legacy.id]
    assert await repository.list_report_ids(
        _JOB_ID,
        _PRINCIPAL,
    ) == [legacy.id]

    await restarted.store_report(candidate)
    committed = await FindingStore(job_path).get_report(candidate.id)
    assert committed is not None and committed.id == candidate.id
    assert _stage_paths(job_path) == []


def test_v2_report_state_limit_is_exactly_four_kibibytes() -> None:
    assert MAX_REPORT_KEY_STATE_BYTES == _STATE_LIMIT_BYTES


def test_report_state_rejects_4097_bytes_before_json_parser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parsed_lengths: list[int] = []

    def observe_parser(payload: bytes) -> dict[str, object]:
        parsed_lengths.append(len(payload))
        return {}

    monkeypatch.setattr(finding_store_module, "_closed_json_object", observe_parser)
    with pytest.raises(ReportHeadIntegrityError, match="fields"):
        finding_store_module._decode_report_head_key_state(b"x" * _STATE_LIMIT_BYTES)
    assert parsed_lengths == [_STATE_LIMIT_BYTES]

    with pytest.raises(ReportHeadIntegrityError, match="limit"):
        finding_store_module._decode_report_head_key_state(
            b"x" * (_STATE_LIMIT_BYTES + 1)
        )
    assert parsed_lengths == [_STATE_LIMIT_BYTES]


def test_sub_limit_deeply_nested_state_json_has_typed_integrity_error() -> None:
    depth = min(sys.getrecursionlimit() + 100, 1_900)
    payload = b"[" * depth + b"0" + b"]" * depth
    assert len(payload) < _STATE_LIMIT_BYTES

    with pytest.raises(ReportHeadIntegrityError, match="JSON|object|malformed"):
        finding_store_module._decode_report_head_key_state(payload)


def test_nested_duplicate_state_field_preserves_duplicate_integrity_error() -> None:
    payload = b'{"head":{"report_id":"a","report_id":"b"}}'
    assert len(payload) < _STATE_LIMIT_BYTES

    with pytest.raises(ReportHeadIntegrityError, match="duplicate"):
        finding_store_module._decode_report_head_key_state(payload)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("constant_name", "constant_value"),
    [
        ("NaN", float("nan")),
        ("Infinity", float("inf")),
        ("-Infinity", float("-inf")),
    ],
)
@pytest.mark.parametrize("surface", ["head", "generation", "store"])
async def test_nonfinite_nested_state_json_fails_typed_without_mutation(
    tmp_path: Path,
    constant_name: str,
    constant_value: float,
    surface: Literal["head", "generation", "store"],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="active", job_id=_JOB_ID))
    state_path = job_path / _STATE_NAME
    record = json.loads(state_path.read_bytes())
    assert isinstance(record, dict)
    nested_head = record["head"]
    assert isinstance(nested_head, dict)
    nested_head["size_bytes"] = constant_value
    malformed = json.dumps(
        record,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    assert constant_name.encode("ascii") in malformed
    assert len(malformed) < _STATE_LIMIT_BYTES
    state_path.write_bytes(malformed)
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="JSON|malformed|HEAD"):
        if surface == "head":
            read_authenticated_report_head(
                job_path,
                None,
                expected_job_id=_JOB_ID,
            )
        elif surface == "generation":
            await repository.get_report_generation(_JOB_ID, _PRINCIPAL)
        else:
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["active", "pending"])
@pytest.mark.parametrize("surface", ["head", "store"])
async def test_exponent_overflow_nested_state_fails_typed_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: Literal["active", "pending"],
    surface: Literal["head", "store"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    if phase == "active":
        await store.store_report(Report(id="active", job_id=_JOB_ID))
    else:
        await _interrupt_first_commit_before_active(
            monkeypatch,
            store,
            job_path,
            Report(id="pending", job_id=_JOB_ID),
        )
    state_path = job_path / _STATE_NAME
    malformed = _replace_first_size_bytes_with_exponent(state_path.read_bytes())
    assert b"1e9999" in malformed
    assert len(malformed) < _STATE_LIMIT_BYTES
    state_path.write_bytes(malformed)
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="JSON|malformed|HEAD"):
        if surface == "head":
            read_authenticated_report_head(
                job_path,
                None,
                expected_job_id=_JOB_ID,
            )
        else:
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
async def test_exponent_overflow_direct_head_preserves_typed_integrity_boundary(
    tmp_path: Path,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="active", job_id=_JOB_ID))
    key = load_existing_report_head_key(job_path)
    assert key is not None
    payload = _replace_first_size_bytes_with_exponent(
        report_commit_head_path(job_path, "active").read_bytes()
    )

    with pytest.raises(ReportHeadIntegrityError, match="JSON|malformed|HEAD"):
        decode_report_head(
            payload,
            key=key,
            expected_job_id=_JOB_ID,
            expected_report_id="active",
            latest=False,
        )


def test_decimal_integer_limit_preserves_typed_integrity_boundary() -> None:
    original_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(640)
        payload = b'{"sequence":' + (b"1" * 641) + b"}"
        assert len(payload) < MAX_REPORT_KEY_STATE_BYTES
        with pytest.raises(ReportHeadIntegrityError, match="JSON|malformed|HEAD"):
            decode_report_head(
                payload,
                key=b"i" * 32,
                expected_job_id=_JOB_ID,
                expected_report_id="integer-limit",
                latest=False,
            )
    finally:
        sys.set_int_max_str_digits(original_limit)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "creation_order",
    [("alpha", "zeta"), ("zeta", "alpha")],
    ids=["ascending-creation", "reverse-creation"],
)
async def test_equal_mtime_legacy_latest_is_invariant_across_pending_transition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    creation_order: tuple[str, str],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    tied_mtime_ns = 1_700_000_000_000_000_000
    for report_id in creation_order:
        _write_genuine_legacy(
            job_path,
            Report(id=report_id, job_id=_JOB_ID),
            mtime_ns=tied_mtime_ns,
        )

    before = await store.get_latest_report()
    assert before is not None and before.id == "zeta"
    await _interrupt_first_commit_before_active(
        monkeypatch,
        store,
        job_path,
        Report(id="candidate", job_id=_JOB_ID),
    )
    after = await FindingStore(job_path).get_latest_report()
    assert after is not None and after.id == before.id == "zeta"


@pytest.mark.asyncio
async def test_historical_raw_key_exact_old_commit_remains_readable(
    tmp_path: Path,
) -> None:
    repository, job_path, store, heads = _make_stale_historical_job(tmp_path)

    head = read_authenticated_report_head(job_path, "a", expected_job_id=_JOB_ID)
    snapshot = read_authenticated_report_snapshot(job_path, "a", expected_job_id=_JOB_ID)
    direct = await store.get_report("a")
    through_repository = await repository.get_report(
        _JOB_ID,
        _PRINCIPAL,
        "a",
    )
    assert head is not None and head.sequence == heads["a"].sequence
    assert snapshot is not None and snapshot.head.report_id == "a"
    assert direct is not None and direct.id == "a"
    assert through_repository is not None and through_repository.id == "a"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "condition",
    [
        "valid-stable",
        "valid-stage",
        "missing",
        "wrong-size",
        "wrong-hash",
        "wrong-id",
        "oversized",
        "hardlink",
        "symlink",
        "directory",
    ],
)
async def test_historical_writer_validates_prior_canonical_payload_before_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    condition: Literal[
        "valid-stable",
        "valid-stage",
        "missing",
        "wrong-size",
        "wrong-hash",
        "wrong-id",
        "oversized",
        "hardlink",
        "symlink",
        "directory",
    ],
) -> None:
    _repository, job_path, store, heads = _make_stale_historical_job(tmp_path)
    prior_head = heads["b"]
    stable = _report_path(job_path, prior_head.report_id)
    valid_payload = stable.read_bytes()
    stage = (
        job_path
        / "reports"
        / f"{_STAGE_PREFIX}{prior_head.commit_nonce}{_STAGE_SUFFIX}"
    )
    outside = tmp_path / f"outside-historical-payload-{condition}"
    if condition == "valid-stage":
        stable.unlink()
        stage.write_bytes(valid_payload)
    elif condition == "missing":
        stable.unlink()
    elif condition == "wrong-size":
        stable.write_bytes(valid_payload + b"x")
    elif condition == "wrong-hash":
        stable.write_bytes(bytes([valid_payload[0] ^ 1]) + valid_payload[1:])
    elif condition == "wrong-id":
        wrong_payload = Report(id="wrong", job_id=_JOB_ID).model_dump_json().encode()
        wrong_head, encoded = _historical_head(
            key=b"h" * 32,
            job_id=_JOB_ID,
            report_id="b",
            sequence=prior_head.sequence,
            payload=wrong_payload,
        )
        stable.write_bytes(wrong_payload)
        report_commit_head_path(job_path, "b").write_bytes(encoded)
        prior_head = wrong_head
    elif condition == "oversized":
        with stable.open("wb") as handle:
            handle.seek(MAX_STORED_REPORT_BYTES)
            handle.write(b"x")
    elif condition == "directory":
        stable.unlink()
        stable.mkdir()
    elif condition in {"hardlink", "symlink"}:
        stable.unlink()
        outside.write_bytes(valid_payload)
        if condition == "hardlink":
            os.link(outside, stable)
        else:
            _make_file_symlink_or_reparse(stable, outside, monkeypatch)

    if condition in {"valid-stable", "valid-stage"}:
        await store.store_report(Report(id="next", job_id=_JOB_ID))
        latest = await FindingStore(job_path).get_latest_report()
        assert latest is not None and latest.id == "next"
        assert not stage.exists()
        return

    assert read_authenticated_report_head(
        job_path,
        "a",
        expected_job_id=_JOB_ID,
    ) is not None
    excluded = {stable} if condition == "oversized" else set()
    before_files = {
        path.relative_to(job_path).as_posix(): path.read_bytes()
        for path in sorted(job_path.rglob("*"))
        if path.is_file() and path not in excluded
    }
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }
    prior_size = (
        stable.stat().st_size
        if condition not in {"directory", "missing"}
        else None
    )
    expected_error = (
        UnsafePathError
        if condition in {"hardlink", "symlink", "directory"}
        else ReportHeadIntegrityError
    )

    with pytest.raises(expected_error):
        await store.store_report(Report(id="next", job_id=_JOB_ID))

    after_files = {
        path.relative_to(job_path).as_posix(): path.read_bytes()
        for path in sorted(job_path.rglob("*"))
        if path.is_file() and path not in excluded
    }
    assert after_files == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries
    if condition == "directory":
        assert stable.is_dir()
    elif condition != "missing":
        assert stable.stat().st_size == prior_size
    if outside.exists():
        assert outside.read_bytes() == valid_payload


@pytest.mark.asyncio
@pytest.mark.parametrize("lower_valid", [True, False], ids=["all-valid", "lower-corrupt"])
async def test_historical_migration_validates_every_exact_payload(
    tmp_path: Path,
    lower_valid: bool,
) -> None:
    _repository, job_path, store, _heads = _make_stale_historical_job(tmp_path)
    lower = _report_path(job_path, "a")
    if not lower_valid:
        payload = lower.read_bytes()
        lower.write_bytes(bytes([payload[0] ^ 1]) + payload[1:])
    assert read_authenticated_report_head(
        job_path,
        "a",
        expected_job_id=_JOB_ID,
    ) is not None

    if lower_valid:
        await store.store_report(Report(id="next", job_id=_JOB_ID))
        latest = await FindingStore(job_path).get_latest_report()
        assert latest is not None and latest.id == "next"
        return

    before_files = _file_snapshot(job_path)
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }
    with pytest.raises(ReportHeadIntegrityError):
        await store.store_report(Report(id="next", job_id=_JOB_ID))
    assert _file_snapshot(job_path) == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries


@pytest.mark.asyncio
async def test_historical_lower_exact_uses_valid_canonical_stage_fallback(
    tmp_path: Path,
) -> None:
    _repository, job_path, store, heads = _make_stale_historical_job(tmp_path)
    lower_head = heads["a"]
    lower_stable = _report_path(job_path, lower_head.report_id)
    lower_payload = lower_stable.read_bytes()
    lower_stable.unlink()
    lower_stage = (
        job_path
        / "reports"
        / f"{_STAGE_PREFIX}{lower_head.commit_nonce}{_STAGE_SUFFIX}"
    )
    lower_stage.write_bytes(lower_payload)

    await store.store_report(Report(id="next", job_id=_JOB_ID))

    assert not lower_stage.exists()
    restored = await FindingStore(job_path).get_report(lower_head.report_id)
    assert restored is not None and restored.id == lower_head.report_id
    assert lower_stable.read_bytes() == lower_payload


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_historical_migration_exact_payload_aggregate_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    key = b"g" * 32
    total = MAX_STORED_REPORT_BYTES + extra
    sizes = (total // 2, total - total // 2)
    heads: list[ReportCommitHead] = []
    stable_paths: list[Path] = []
    for sequence, (report_id, size) in enumerate(
        zip(("a", "b"), sizes, strict=True),
        start=1,
    ):
        base = Report(id=report_id, job_id=_JOB_ID).model_dump_json().encode()
        assert len(base) < size
        payload = base + b" " * (size - len(base))
        stable = _report_path(job_path, report_id)
        stable.write_bytes(payload)
        head, encoded = _historical_head(
            key=key,
            job_id=_JOB_ID,
            report_id=report_id,
            sequence=sequence,
            payload=payload,
        )
        heads.append(head)
        stable_paths.append(stable)
        report_commit_head_path(job_path, report_id).write_bytes(encoded)
    (job_path / _STATE_NAME).write_bytes(key)
    latest_report_head_path(job_path).write_bytes(
        encode_latest_report_head(heads[-1], key=key)
    )
    assert sum(head.size_bytes for head in heads) == total
    assert read_authenticated_report_head(
        job_path,
        "a",
        expected_job_id=_JOB_ID,
    ) is not None
    payload_reads: list[Path] = []
    original_read = AtomicFileTransaction.read_bytes

    def tracked_read(
        transaction: AtomicFileTransaction,
        path: Path,
        *,
        max_bytes: int,
    ) -> bytes:
        if path in stable_paths:
            payload_reads.append(path)
        return original_read(transaction, path, max_bytes=max_bytes)

    monkeypatch.setattr(AtomicFileTransaction, "read_bytes", tracked_read)
    if extra == 0:
        await store.store_report(Report(id="next", job_id=_JOB_ID))
        assert payload_reads == stable_paths
        latest = await FindingStore(job_path).get_latest_report()
        assert latest is not None and latest.id == "next"
    else:
        before = {
            path.relative_to(job_path).as_posix(): path.read_bytes()
            for path in (
                job_path / _STATE_NAME,
                report_commit_head_path(job_path, "a"),
                report_commit_head_path(job_path, "b"),
                latest_report_head_path(job_path),
            )
        }
        with pytest.raises(ReportHeadIntegrityError, match="aggregate|size|payload"):
            await store.store_report(Report(id="next", job_id=_JOB_ID))
        assert payload_reads == []
        assert {
            path.relative_to(job_path).as_posix(): path.read_bytes()
            for path in (
                job_path / _STATE_NAME,
                report_commit_head_path(job_path, "a"),
                report_commit_head_path(job_path, "b"),
                latest_report_head_path(job_path),
            )
        } == before
        assert [path.stat().st_size for path in stable_paths] == list(sizes)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "surface",
    ["head", "snapshot", "store-latest", "store-list", "repository-latest", "repository-list"],
)
async def test_historical_raw_key_stale_latest_resolves_highest_exact_commit(
    tmp_path: Path,
    surface: Literal[
        "head",
        "snapshot",
        "store-latest",
        "store-list",
        "repository-latest",
        "repository-list",
    ],
) -> None:
    repository, job_path, store, heads = _make_stale_historical_job(tmp_path)

    if surface == "head":
        head = read_authenticated_report_head(job_path, None, expected_job_id=_JOB_ID)
        assert head is not None and head.report_id == "b" and head.sequence == 2
    elif surface == "snapshot":
        snapshot = read_authenticated_report_snapshot(
            job_path,
            None,
            expected_job_id=_JOB_ID,
        )
        assert snapshot is not None and snapshot.head.report_id == "b"
    elif surface == "store-latest":
        latest = await store.get_latest_report()
        assert latest is not None and latest.id == "b"
    elif surface == "store-list":
        assert await store.list_reports() == ["a", "b"]
    elif surface == "repository-latest":
        latest = await repository.get_report(_JOB_ID, _PRINCIPAL)
        expected_b_generation = repository._report_generation(
            job_id=_JOB_ID,
            principal_id=_PRINCIPAL,
            head=heads["b"],
            latest=True,
        )
        latest_generation = await repository.get_report_generation(
            _JOB_ID,
            _PRINCIPAL,
        )
        assert latest is not None and latest.id == "b"
        assert latest_generation == expected_b_generation
    else:
        assert await repository.list_report_ids(
            _JOB_ID,
            _PRINCIPAL,
        ) == ["a", "b"]


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["latest", "generation", "list", "store"])
async def test_historical_lower_latest_requires_matching_exact_commit(
    tmp_path: Path,
    surface: Literal["latest", "generation", "list", "store"],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    key = b"o" * 32
    for report_id, sequence in (("a", 1), ("b", 3)):
        report = Report(id=report_id, job_id=_JOB_ID)
        payload = report.model_dump_json().encode("utf-8")
        _report_path(job_path, report_id).write_bytes(payload)
        _head, encoded = _historical_head(
            key=key,
            job_id=_JOB_ID,
            report_id=report_id,
            sequence=sequence,
            payload=payload,
        )
        report_commit_head_path(job_path, report_id).write_bytes(encoded)
    orphan_payload = Report(id="x", job_id=_JOB_ID).model_dump_json().encode("utf-8")
    orphan, _encoded = _historical_head(
        key=key,
        job_id=_JOB_ID,
        report_id="x",
        sequence=2,
        payload=orphan_payload,
    )
    (job_path / _STATE_NAME).write_bytes(key)
    latest_report_head_path(job_path).write_bytes(
        encode_latest_report_head(orphan, key=key)
    )
    _provision_report_transaction_lock(job_path)
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="latest|exact|HEAD|commit"):
        if surface == "latest":
            await store.get_latest_report()
        elif surface == "generation":
            await repository.get_report_generation(_JOB_ID, _PRINCIPAL)
        elif surface == "list":
            await store.list_reports()
        else:
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "surface",
    ["store-exact", "store-latest", "repository-exact", "repository-latest"],
)
async def test_legacy_to_active_transition_uses_one_visible_read_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    surface: Literal[
        "store-exact",
        "store-latest",
        "repository-exact",
        "repository-latest",
    ],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(
        id="same",
        job_id=_JOB_ID,
        seed_urls=["https://legacy.example.test/"],
    )
    committed = legacy.model_copy(
        update={"seed_urls": ["https://active.example.test/"]}
    )
    _write_genuine_legacy(job_path, legacy)
    original_to_thread = asyncio.to_thread
    transitioned = False
    transition_in_progress = False

    async def transition_after_first_storage_read(
        function: Callable[..., object],
        /,
        *args: object,
        **kwargs: object,
    ) -> object:
        nonlocal transitioned, transition_in_progress
        result = await original_to_thread(function, *args, **kwargs)
        if transitioned or transition_in_progress:
            return result
        transitioned = True
        transition_in_progress = True
        try:
            await FindingStore(job_path).store_report(committed)
        finally:
            transition_in_progress = False
        return result

    monkeypatch.setattr(asyncio, "to_thread", transition_after_first_storage_read)
    if surface == "store-exact":
        visible = await store.get_report("same")
    elif surface == "store-latest":
        visible = await store.get_latest_report()
    elif surface == "repository-exact":
        visible = await repository.get_report(_JOB_ID, _PRINCIPAL, "same")
    else:
        visible = await repository.get_report(_JOB_ID, _PRINCIPAL)

    assert transitioned
    assert visible is not None
    assert visible.id == legacy.id
    assert visible.seed_urls == legacy.seed_urls
    active = await original_to_thread(
        read_authenticated_report_snapshot,
        job_path,
        None,
        expected_job_id=_JOB_ID,
    )
    assert active is not None and active.head.report_id == committed.id


@pytest.mark.asyncio
async def test_normal_active_commit_cleans_stage_and_stable_tamper_fails_closed(
    tmp_path: Path,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    report = Report(
        id="active",
        job_id=_JOB_ID,
        seed_urls=["https://original.example.test/"],
    )
    stable_path = await store.store_report(report)
    assert _stage_paths(job_path) == []

    tampered = report.model_copy(
        update={"seed_urls": ["https://tampered.example.test/"]}
    )
    stable_path.write_text(tampered.model_dump_json(), encoding="utf-8")

    with pytest.raises(ReportHeadIntegrityError, match="stage|payload|HEAD"):
        await FindingStore(job_path).get_report(report.id)
    with pytest.raises(ReportHeadIntegrityError, match="stage|payload|HEAD"):
        read_authenticated_report_snapshot(
            job_path,
            report.id,
            expected_job_id=_JOB_ID,
        )
    with pytest.raises(ReportHeadIntegrityError, match="stage|payload|HEAD"):
        await repository.get_report_snapshot(
            _JOB_ID,
            _PRINCIPAL,
            report.id,
        )


@pytest.mark.asyncio
async def test_post_active_interruption_recovers_from_canonical_stage_then_repairs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    candidate = Report(
        id="candidate",
        job_id=_JOB_ID,
        seed_urls=["https://candidate.example.test/"],
    )
    stage_path = await _interrupt_after_active_before_stable(
        monkeypatch,
        store,
        job_path,
        candidate,
    )
    assert stage_path.is_file()
    assert not _report_path(job_path, candidate.id).exists()

    restarted = FindingStore(job_path)
    exact = await restarted.get_report(candidate.id)
    latest = await restarted.get_latest_report()
    snapshot = await repository.get_report_snapshot(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    )
    generation = await repository.get_report_generation(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    )
    assert exact is not None and exact.seed_urls == candidate.seed_urls
    assert latest is not None and latest.id == candidate.id
    assert snapshot is not None and snapshot[0].id == candidate.id
    assert generation is not None
    assert await restarted.list_reports() == [candidate.id]

    await restarted.store_report(candidate)
    assert _report_path(job_path, candidate.id).is_file()
    assert _stage_paths(job_path) == []


@pytest.mark.asyncio
async def test_repeated_pre_state_failures_and_restart_do_not_leak_stages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(id="legacy", job_id=_JOB_ID)
    _write_genuine_legacy(job_path, legacy)
    state_path = job_path / _STATE_NAME

    for attempt in range(3):
        original, observed = _install_replace_failure(
            monkeypatch,
            lambda path: path == state_path,
            message=f"forced PENDING state failure {attempt}",
        )
        with pytest.raises(OSError, match="PENDING state"):
            await store.store_report(
                Report(
                    id="candidate",
                    job_id=_JOB_ID,
                    warnings=[f"attempt-{attempt}"],
                )
            )
        monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
        assert observed == [state_path]
        assert not state_path.exists()
        restarted = FindingStore(job_path)
        visible = await restarted.get_report(legacy.id)
        assert visible is not None and visible.id == legacy.id
        assert _stage_paths(job_path) == []
        store = restarted


@pytest.mark.asyncio
async def test_repeated_active_update_failures_and_restart_do_not_leak_stages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    baseline = Report(
        id="active",
        job_id=_JOB_ID,
        seed_urls=["https://baseline.example.test/"],
    )
    await store.store_report(baseline)
    state_path = job_path / _STATE_NAME

    for attempt in range(3):
        original, observed = _install_replace_failure(
            monkeypatch,
            lambda path: path == state_path,
            message=f"forced ACTIVE update state failure {attempt}",
        )
        with pytest.raises(OSError, match="ACTIVE update"):
            await store.store_report(
                baseline.model_copy(
                    update={"warnings": [f"attempt-{attempt}"]}
                )
            )
        monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
        assert observed == [state_path]
        restarted = FindingStore(job_path)
        visible = await restarted.get_report(baseline.id)
        assert visible is not None and visible.seed_urls == baseline.seed_urls
        assert _stage_paths(job_path) == []
        store = restarted


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["missing", "tampered"])
async def test_active_state_missing_or_tampered_never_downgrades(
    tmp_path: Path,
    mutation: Literal["missing", "tampered"],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    report = Report(id="active", job_id=_JOB_ID)
    await store.store_report(report)
    state_path = job_path / _STATE_NAME
    if mutation == "missing":
        state_path.unlink()
    else:
        payload = bytearray(state_path.read_bytes())
        payload[len(payload) // 2] ^= 1
        state_path.write_bytes(payload)

    with pytest.raises(ReportHeadIntegrityError):
        await FindingStore(job_path).get_report(report.id)
    with pytest.raises(ReportHeadIntegrityError):
        await repository.get_report(_JOB_ID, _PRINCIPAL, report.id)


@pytest.mark.asyncio
@pytest.mark.parametrize("replacement", ["directory", "hardlink"])
async def test_active_state_unsafe_path_is_rejected(
    tmp_path: Path,
    replacement: Literal["directory", "hardlink"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    report = Report(id="active", job_id=_JOB_ID)
    await store.store_report(report)
    state_path = job_path / _STATE_NAME
    state_payload = state_path.read_bytes()
    state_path.unlink()
    if replacement == "directory":
        state_path.mkdir()
    else:
        alias = tmp_path / "state-hardlink-source"
        alias.write_bytes(state_payload)
        os.link(alias, state_path)

    with pytest.raises(UnsafePathError):
        await FindingStore(job_path).get_report(report.id)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mutation", "expected_error"),
    [
        ("missing", ReportHeadIntegrityError),
        ("tampered", ReportHeadIntegrityError),
        ("directory", UnsafePathError),
        ("hardlink", UnsafePathError),
    ],
)
async def test_canonical_active_stage_missing_tampered_or_unsafe_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: Literal["missing", "tampered", "directory", "hardlink"],
    expected_error: type[Exception],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    report = Report(id="active", job_id=_JOB_ID)
    stage_path = await _interrupt_after_active_before_stable(
        monkeypatch,
        store,
        job_path,
        report,
    )
    stage_payload = stage_path.read_bytes()
    stage_path.unlink()
    if mutation == "tampered":
        stage_path.write_bytes(stage_payload + b"x")
    elif mutation == "directory":
        stage_path.mkdir()
    elif mutation == "hardlink":
        alias = tmp_path / "stage-hardlink-source"
        alias.write_bytes(stage_payload)
        os.link(alias, stage_path)

    with pytest.raises(expected_error):
        await FindingStore(job_path).get_report(report.id)


@pytest.mark.asyncio
@pytest.mark.parametrize("same_id", [False, True], ids=["distinct-ids", "same-id"])
async def test_concurrent_first_writers_form_one_monotonic_active_history(
    tmp_path: Path,
    same_id: bool,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    count = 6
    reports = [
        Report(
            id="shared" if same_id else f"report-{index}",
            job_id=_JOB_ID,
            seed_urls=[f"https://writer-{index}.example.test/"],
        )
        for index in range(count)
    ]
    start = asyncio.Event()

    async def writer(report: Report) -> Path:
        await start.wait()
        return await store.store_report(report)

    tasks = [asyncio.create_task(writer(report)) for report in reports]
    start.set()
    paths = await asyncio.gather(*tasks)

    assert all(path.is_file() for path in paths)
    assert _stage_paths(job_path) == []
    latest_head = read_authenticated_report_head(
        job_path,
        None,
        expected_job_id=_JOB_ID,
    )
    assert latest_head is not None and latest_head.sequence == count
    expected_ids = ["shared"] if same_id else [f"report-{index}" for index in range(count)]
    assert await store.list_reports() == expected_ids
    assert await repository.list_report_ids(
        _JOB_ID,
        _PRINCIPAL,
    ) == expected_ids
    if not same_id:
        exact_sequences = {
            head.sequence
            for report_id in expected_ids
            if (
                head := read_authenticated_report_head(
                    job_path,
                    report_id,
                    expected_job_id=_JOB_ID,
                )
            )
            is not None
        }
        assert exact_sequences == set(range(1, count + 1))


@pytest.mark.asyncio
@pytest.mark.parametrize("marker", ["valid", "malformed"])
async def test_keyless_stage_marker_fails_closed_on_every_read_surface(
    tmp_path: Path,
    marker: Literal["valid", "malformed"],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(id="legacy", job_id=_JOB_ID)
    _write_genuine_legacy(job_path, legacy)
    nonce = "a" * 64 if marker == "valid" else "not-a-canonical-nonce"
    stage_path = job_path / "reports" / f"{_STAGE_PREFIX}{nonce}{_STAGE_SUFFIX}"
    stage_path.write_bytes(b"unreferenced-stage")

    with pytest.raises(ReportHeadIntegrityError, match="key|stage|marker"):
        await store.get_report(legacy.id)
    with pytest.raises(ReportHeadIntegrityError, match="key|stage|marker"):
        await store.get_latest_report()
    with pytest.raises(ReportHeadIntegrityError, match="key|stage|marker"):
        await store.list_reports()
    with pytest.raises(ReportHeadIntegrityError, match="key|stage|marker"):
        await repository.get_report(_JOB_ID, _PRINCIPAL, legacy.id)
    with pytest.raises(ReportHeadIntegrityError, match="key|stage|marker"):
        await repository.list_report_ids(_JOB_ID, _PRINCIPAL)


@pytest.mark.asyncio
async def test_keyless_writer_cleanup_removes_valid_orphan_before_restart_commit(
    tmp_path: Path,
) -> None:
    _repository, job_path, _store = _owned_uninitialized_store(tmp_path)
    orphan = job_path / "reports" / f"{_STAGE_PREFIX}{'d' * 64}{_STAGE_SUFFIX}"
    orphan.write_bytes(b"orphan")

    restarted = FindingStore(job_path)
    await restarted.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert not orphan.exists()
    assert _stage_paths(job_path) == []
    committed = await FindingStore(job_path).get_report("candidate")
    assert committed is not None and committed.id == "candidate"


@pytest.mark.asyncio
async def test_keyless_orphan_stage_limit_stops_before_later_noise_without_unlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    reports_path = job_path / "reports"
    stages = [
        reports_path / f"{_STAGE_PREFIX}{index:064x}{_STAGE_SUFFIX}"
        for index in range(3)
    ]
    noise = [reports_path / f"noise-{index}.txt" for index in range(100)]
    for path in (*stages, *noise):
        path.write_bytes(path.name.encode("ascii"))
    ordered = [*stages, *noise]
    visited: list[str] = []
    original_iterdir = Path.iterdir

    def tracked_iterdir(path: Path) -> Iterator[Path]:
        if path != reports_path:
            return original_iterdir(path)

        def iterator() -> Iterator[Path]:
            for candidate in ordered:
                visited.append(candidate.name)
                yield candidate

        return iterator()

    monkeypatch.setattr(Path, "iterdir", tracked_iterdir)
    monkeypatch.setattr(finding_store_module, "MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES", 2)
    with pytest.raises(ReportHeadIntegrityError, match="eligible entry limit"):
        await store.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert visited == [path.name for path in stages]
    assert all(path.is_file() for path in stages)


@pytest.mark.asyncio
@pytest.mark.parametrize("namespace", ["state", "stage", "latest", "stable"])
async def test_restart_cleans_unambiguous_atomic_temps(
    tmp_path: Path,
    namespace: Literal["state", "stage", "latest", "stable"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    baseline = Report(id="a", job_id=_JOB_ID)
    await store.store_report(baseline)
    if namespace == "state":
        target = job_path / _STATE_NAME
    elif namespace == "stage":
        target = job_path / "reports" / f"{_STAGE_PREFIX}{'f' * 64}{_STAGE_SUFFIX}"
    elif namespace == "latest":
        target = latest_report_head_path(job_path)
    else:
        target = _report_path(job_path, baseline.id)
    temporary = _create_atomic_temp(target, b"partial abrupt-termination bytes")

    await FindingStore(job_path).store_report(Report(id="b", job_id=_JOB_ID))

    assert not temporary.exists()
    latest = await FindingStore(job_path).get_latest_report()
    assert latest is not None and latest.id == "b"


@pytest.mark.asyncio
@pytest.mark.parametrize("budget", ["total", "eligible"])
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_job_root_state_atomic_temp_scan_is_bounded_before_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    budget: Literal["total", "eligible"],
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    _provision_report_transaction_lock(job_path)
    injected_limit = 2
    state_path = job_path / _STATE_NAME
    temporaries = [
        _create_atomic_temp(state_path, f"partial-{index}".encode("ascii"))
        for index in range(injected_limit + extra)
    ]
    visited: list[str] = []
    original_iterdir = Path.iterdir

    def controlled_iterdir(path: Path) -> Iterator[Path]:
        if path != job_path:
            return original_iterdir(path)

        def entries() -> Iterator[Path]:
            for temporary in temporaries:
                visited.append(temporary.name)
                yield temporary

        return entries()

    monkeypatch.setattr(Path, "iterdir", controlled_iterdir)
    if budget == "total":
        monkeypatch.setattr(
            finding_store_module,
            "MAX_REPORT_DIRECTORY_ENTRIES",
            injected_limit,
        )
        expected_error = "entry limit"
    else:
        monkeypatch.setattr(
            finding_store_module,
            "MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES",
            injected_limit,
        )
        expected_error = "eligible entry limit"

    if extra == 0:
        await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        assert visited == [path.name for path in temporaries]
        assert all(not path.exists() for path in temporaries)
        return

    before_files = _file_snapshot(job_path)
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }
    with pytest.raises(ReportHeadIntegrityError, match=expected_error):
        await store.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert visited == [path.name for path in temporaries]
    assert all(path.is_file() for path in temporaries)
    assert _file_snapshot(job_path) == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries


@pytest.mark.asyncio
async def test_restart_cleans_complete_authenticated_exact_head_temp(
    tmp_path: Path,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="a", job_id=_JOB_ID))
    exact_path = report_commit_head_path(job_path, "a")
    temporary = _create_atomic_temp(exact_path, exact_path.read_bytes())

    await FindingStore(job_path).store_report(Report(id="b", job_id=_JOB_ID))

    assert not temporary.exists()
    assert await FindingStore(job_path).list_reports() == ["a", "b"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "surface",
    ["exact", "latest", "generation", "exact-generation", "snapshot", "list"],
)
async def test_reads_exclude_complete_authenticated_exact_head_temp_before_writer(
    tmp_path: Path,
    surface: Literal[
        "exact",
        "latest",
        "generation",
        "exact-generation",
        "snapshot",
        "list",
    ],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="a", job_id=_JOB_ID))
    exact_path = report_commit_head_path(job_path, "a")
    temporary = _create_atomic_temp(exact_path, exact_path.read_bytes())

    if surface == "exact":
        report = await FindingStore(job_path).get_report("a")
        assert report is not None and report.id == "a"
    elif surface == "latest":
        report = await FindingStore(job_path).get_latest_report()
        assert report is not None and report.id == "a"
    elif surface == "generation":
        assert await repository.get_report_generation(_JOB_ID, _PRINCIPAL) is not None
    elif surface == "exact-generation":
        assert (
            await repository.get_report_generation(_JOB_ID, _PRINCIPAL, "a")
            is not None
        )
    elif surface == "snapshot":
        snapshot = await repository.get_report_snapshot(_JOB_ID, _PRINCIPAL, "a")
        assert snapshot is not None and snapshot[0].id == "a"
    else:
        assert await FindingStore(job_path).list_reports() == ["a"]

    assert temporary.is_file()


@pytest.mark.asyncio
async def test_restart_cleans_complete_exact_temp_for_maximum_report_id(
) -> None:
    # Keep the fixture below Win32's legacy path ceiling while exercising the
    # full portable report-ID boundary itself.
    with tempfile.TemporaryDirectory(prefix="bi-", dir=Path.cwd()) as directory:
        _repository, job_path, store = _owned_uninitialized_store(Path(directory))
        report_id = "r" * 128
        await store.store_report(Report(id=report_id, job_id=_JOB_ID))
        exact_path = report_commit_head_path(job_path, report_id)
        temporary = _create_atomic_temp(exact_path, exact_path.read_bytes())
        suffix = temporary.name.removeprefix(REPORT_HEAD_PREFIX).removesuffix(".tmp")
        assert len(suffix) > 128

        restored_before_writer = await FindingStore(job_path).get_report(report_id)
        assert restored_before_writer is not None
        assert restored_before_writer.id == report_id
        assert await FindingStore(job_path).list_reports() == [report_id]
        assert temporary.is_file()

        await FindingStore(job_path).store_report(Report(id="next", job_id=_JOB_ID))

        assert not temporary.exists()
        restored = await FindingStore(job_path).get_report(report_id)
        assert restored is not None and restored.id == report_id


@pytest.mark.asyncio
async def test_partial_ambiguous_exact_head_temp_requires_manual_recovery(
    tmp_path: Path,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="a", job_id=_JOB_ID))
    temporary = _create_atomic_temp(
        report_commit_head_path(job_path, "a"),
        b"partial abrupt-termination bytes",
    )
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="HEAD|temporary|canonical"):
        await FindingStore(job_path).get_report("a")
    with pytest.raises(ReportHeadIntegrityError, match="HEAD|temporary|canonical"):
        await FindingStore(job_path).list_reports()

    with pytest.raises(ReportHeadIntegrityError, match="HEAD|temporary|canonical"):
        await FindingStore(job_path).store_report(Report(id="b", job_id=_JOB_ID))

    assert temporary.is_file()
    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
async def test_exact_head_temp_shape_does_not_hide_legitimate_dotted_report_id(
    tmp_path: Path,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    collision_id = "a.deadbeef.tmp"
    await store.store_report(Report(id=collision_id, job_id=_JOB_ID))
    exact_path = report_commit_head_path(job_path, collision_id)
    temporary = _create_atomic_temp(exact_path, exact_path.read_bytes())

    assert exact_path.is_file()
    restored = await FindingStore(job_path).get_report(collision_id)
    assert restored is not None and restored.id == collision_id
    assert await FindingStore(job_path).list_reports() == [collision_id]
    assert temporary.is_file()


@pytest.mark.asyncio
async def test_bounded_orphan_cleanup_is_all_or_nothing_and_preserves_canonical_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    canonical = Report(
        id="canonical",
        job_id=_JOB_ID,
        seed_urls=["https://canonical.example.test/"],
    )
    canonical_stage = await _interrupt_after_active_before_stable(
        monkeypatch,
        store,
        job_path,
        canonical,
    )
    orphans = [
        job_path / "reports" / f"{_STAGE_PREFIX}{nonce * 64}{_STAGE_SUFFIX}"
        for nonce in ("a", "b")
    ]
    for index, orphan in enumerate(orphans):
        orphan.write_bytes(f"orphan-{index}".encode("ascii"))

    monkeypatch.setattr(finding_store_module, "MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES", 2)
    with pytest.raises(ReportHeadIntegrityError, match="eligible entry limit"):
        await FindingStore(job_path).store_report(
            Report(id="next", job_id=_JOB_ID)
        )
    assert canonical_stage.is_file()
    assert all(orphan.is_file() for orphan in orphans)
    recovered = await FindingStore(job_path).get_report(canonical.id)
    assert recovered is not None and recovered.seed_urls == canonical.seed_urls

    monkeypatch.setattr(finding_store_module, "MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES", 3)
    await FindingStore(job_path).store_report(Report(id="next", job_id=_JOB_ID))
    assert _stage_paths(job_path) == []
    committed = await FindingStore(job_path).get_latest_report()
    assert committed is not None and committed.id == "next"


@pytest.mark.asyncio
async def test_active_canonical_b_keeps_historical_exact_a_readable(
    tmp_path: Path,
) -> None:
    repository, _job_path, store, _key, _canonical = await _active_two_report_history(
        tmp_path
    )

    direct = await store.get_report("a")
    through_repository = await repository.get_report(
        _JOB_ID,
        _PRINCIPAL,
        "a",
    )
    assert direct is not None and direct.seed_urls == ["https://a.example.test/"]
    assert through_repository is not None and through_repository.id == "a"
    assert await store.list_reports() == ["a", "b"]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["exact", "latest"])
@pytest.mark.parametrize("condition", ["absent", "lower"])
async def test_active_missing_or_lower_derived_head_is_repaired_from_canonical_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    target: Literal["exact", "latest"],
    condition: Literal["absent", "lower"],
) -> None:
    _repository, job_path, store, key, canonical = await _active_two_report_history(
        tmp_path
    )
    target_path = _derived_head_path(job_path, target)
    if condition == "absent":
        target_path.unlink()
    else:
        lower = _write_derived_b_head(
            job_path,
            key=key,
            sequence=1,
            target=target,
        )
        assert lower.sequence < canonical.sequence

    latest = await FindingStore(job_path).get_latest_report()
    historical_a = await FindingStore(job_path).get_report("a")
    assert latest is not None and latest.id == "b"
    assert historical_a is not None and historical_a.id == "a"

    original, observed = _install_replace_failure(
        monkeypatch,
        lambda path: (
            path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
        ),
        message="stop after derived repair",
    )
    with pytest.raises(OSError, match="derived repair"):
        await store.store_report(Report(id="c", job_id=_JOB_ID))
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
    assert len(observed) == 1

    repaired = decode_report_head(
        target_path.read_bytes(),
        key=key,
        expected_job_id=_JOB_ID,
        expected_report_id="b" if target == "exact" else None,
        latest=target == "latest",
    )
    assert repaired.sequence == canonical.sequence
    assert repaired.commit_nonce == canonical.commit_nonce
    assert repaired.content_sha256 == canonical.content_sha256
    assert await FindingStore(job_path).list_reports() == ["a", "b"]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["exact", "latest"])
@pytest.mark.parametrize("condition", ["same-sequence-mismatch", "ahead"])
async def test_active_conflicting_or_ahead_derived_head_fails_closed(
    tmp_path: Path,
    target: Literal["exact", "latest"],
    condition: Literal["same-sequence-mismatch", "ahead"],
) -> None:
    repository, job_path, store, key, canonical = await _active_two_report_history(
        tmp_path
    )
    sequence = canonical.sequence if condition == "same-sequence-mismatch" else 3
    conflicting = _write_derived_b_head(
        job_path,
        key=key,
        sequence=sequence,
        target=target,
    )
    assert conflicting.commit_nonce != canonical.commit_nonce

    with pytest.raises(ReportHeadIntegrityError, match="conflict|canonical|HEAD"):
        await store.get_latest_report()
    with pytest.raises(ReportHeadIntegrityError, match="conflict|canonical|HEAD"):
        await store.list_reports()
    with pytest.raises(ReportHeadIntegrityError, match="conflict|canonical|HEAD"):
        await repository.get_report(_JOB_ID, _PRINCIPAL)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sequence",
    [2, 3],
    ids=["foreign-same-sequence", "foreign-ahead"],
)
@pytest.mark.parametrize(
    "surface",
    [
        "exact",
        "repository",
        "snapshot",
        "exact-generation",
        "latest",
        "generation",
        "list",
        "store",
    ],
)
async def test_active_foreign_exact_at_or_above_canonical_fails_every_surface(
    tmp_path: Path,
    sequence: int,
    surface: Literal[
        "exact",
        "repository",
        "snapshot",
        "exact-generation",
        "latest",
        "generation",
        "list",
        "store",
    ],
) -> None:
    repository, job_path, store, key, canonical = await _active_two_report_history(
        tmp_path
    )
    foreign = _write_foreign_a_head(
        job_path,
        key=key,
        sequence=sequence,
    )
    assert foreign.report_id != canonical.report_id
    assert foreign.sequence >= canonical.sequence
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="conflict|canonical|HEAD"):
        if surface == "exact":
            await store.get_report(canonical.report_id)
        elif surface == "repository":
            await repository.get_report(
                _JOB_ID,
                _PRINCIPAL,
                canonical.report_id,
            )
        elif surface == "snapshot":
            await repository.get_report_snapshot(
                _JOB_ID,
                _PRINCIPAL,
                canonical.report_id,
            )
        elif surface == "exact-generation":
            await repository.get_report_generation(
                _JOB_ID,
                _PRINCIPAL,
                canonical.report_id,
            )
        elif surface == "latest":
            await store.get_latest_report()
        elif surface == "generation":
            await repository.get_report_generation(_JOB_ID, _PRINCIPAL)
        elif surface == "list":
            await store.list_reports()
        else:
            await store.store_report(Report(id="c", job_id=_JOB_ID))

    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["read", "list", "store"])
async def test_active_malformed_reserved_exact_head_fails_closed_without_mutation(
    tmp_path: Path,
    surface: Literal["read", "list", "store"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="canonical", job_id=_JOB_ID))
    malformed = job_path / "reports" / f"{REPORT_HEAD_PREFIX}BAD"
    malformed.write_bytes(b"malformed reserved exact HEAD")
    before_files = _file_snapshot(job_path)
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }

    with pytest.raises(ReportHeadIntegrityError, match="reserved|HEAD|malformed"):
        if surface == "read":
            await store.get_report("canonical")
        elif surface == "list":
            await store.list_reports()
        else:
            await store.store_report(Report(id="next", job_id=_JOB_ID))

    assert _file_snapshot(job_path) == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries


@pytest.mark.asyncio
@pytest.mark.parametrize("replacement", ["hardlink", "symlink", "directory"])
@pytest.mark.parametrize("target_kind", ["stable", "exact", "latest", "state"])
@pytest.mark.parametrize("commit_id", ["a", "b"], ids=["same-id", "new-id"])
async def test_active_projection_targets_are_preflighted_before_linearization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    replacement: Literal["hardlink", "symlink", "directory"],
    target_kind: Literal["stable", "exact", "latest", "state"],
    commit_id: Literal["a", "b"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    await store.store_report(Report(id="a", job_id=_JOB_ID))
    if target_kind == "stable":
        target = _report_path(job_path, commit_id)
    elif target_kind == "exact":
        target = report_commit_head_path(job_path, commit_id)
    elif target_kind == "latest":
        target = latest_report_head_path(job_path)
    else:
        target = job_path / _STATE_NAME
    original_target = target.read_bytes() if target.is_file() else b"outside target"
    if target.exists():
        target.unlink()
    outside = tmp_path / f"outside-{commit_id}-{target_kind}-{replacement}"
    outside.write_bytes(original_target)
    if replacement == "hardlink":
        os.link(outside, target)
    elif replacement == "symlink":
        _make_file_symlink_or_reparse(target, outside, monkeypatch)
    else:
        target.mkdir()
    before_files = _file_snapshot(job_path)
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }
    outside_before = outside.read_bytes()
    candidate = Report(
        id=commit_id,
        job_id=_JOB_ID,
        warnings=["must not publish ACTIVE before target preflight"],
    )

    with pytest.raises(UnsafePathError):
        await store.store_report(candidate)

    assert _file_snapshot(job_path) == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries
    assert outside.read_bytes() == outside_before
    if replacement == "directory":
        assert target.is_dir()
    else:
        assert target.is_file()


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["active", "pending", "historical"])
@pytest.mark.parametrize(
    "replacement",
    [
        "valid",
        "wrong-size",
        "wrong-hash",
        "oversized",
        "hardlink",
        "symlink",
        "directory",
    ],
)
async def test_prior_referenced_stage_is_authenticated_before_any_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: Literal["active", "pending", "historical"],
    replacement: Literal[
        "valid",
        "wrong-size",
        "wrong-hash",
        "oversized",
        "hardlink",
        "symlink",
        "directory",
    ],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    if phase == "active":
        baseline = Report(id="baseline", job_id=_JOB_ID)
        await store.store_report(baseline)
        state = json.loads((job_path / _STATE_NAME).read_bytes())
        nonce = state["head"]["commit_nonce"]
        assert isinstance(nonce, str)
        prior_stage = job_path / "reports" / f"{_STAGE_PREFIX}{nonce}{_STAGE_SUFFIX}"
        valid_payload = _report_path(job_path, baseline.id).read_bytes()
        assert not prior_stage.exists()
    elif phase == "pending":
        prior_stage = await _interrupt_first_commit_before_active(
            monkeypatch,
            store,
            job_path,
            Report(id="pending", job_id=_JOB_ID),
        )
        valid_payload = prior_stage.read_bytes()
        prior_stage.unlink()
    else:
        _repository, job_path, store, heads = _make_stale_historical_job(tmp_path)
        prior_head = heads["b"]
        prior_stage = (
            job_path
            / "reports"
            / f"{_STAGE_PREFIX}{prior_head.commit_nonce}{_STAGE_SUFFIX}"
        )
        valid_payload = _report_path(job_path, prior_head.report_id).read_bytes()
        assert not prior_stage.exists()

    outside = tmp_path / f"outside-prior-stage-{phase}-{replacement}"
    if replacement == "valid":
        prior_stage.write_bytes(valid_payload)
    elif replacement == "wrong-size":
        assert valid_payload
        prior_stage.write_bytes(valid_payload[:-1])
    elif replacement == "wrong-hash":
        assert valid_payload
        prior_stage.write_bytes(bytes([valid_payload[0] ^ 1]) + valid_payload[1:])
    elif replacement == "oversized":
        with prior_stage.open("wb") as handle:
            handle.seek(MAX_STORED_REPORT_BYTES)
            handle.write(b"x")
    elif replacement == "directory":
        prior_stage.mkdir()
    else:
        outside.write_bytes(valid_payload)
        if replacement == "hardlink":
            os.link(outside, prior_stage)
        else:
            _make_file_symlink_or_reparse(prior_stage, outside, monkeypatch)

    if replacement == "valid":
        await store.store_report(Report(id=f"next-{phase}", job_id=_JOB_ID))
        assert not prior_stage.exists()
        latest = await FindingStore(job_path).get_latest_report()
        assert latest is not None and latest.id == f"next-{phase}"
        return

    if phase == "historical":
        assert read_authenticated_report_head(
            job_path,
            "a",
            expected_job_id=_JOB_ID,
        ) is not None
    excluded = {prior_stage} if replacement == "oversized" else set()
    before_files = {
        path.relative_to(job_path).as_posix(): path.read_bytes()
        for path in sorted(job_path.rglob("*"))
        if path.is_file() and path not in excluded
    }
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }
    prior_size = (
        prior_stage.stat().st_size if replacement != "directory" else None
    )
    expected_error = (
        UnsafePathError
        if replacement in {"hardlink", "symlink", "directory"}
        else ReportHeadIntegrityError
    )

    with pytest.raises(expected_error):
        await store.store_report(Report(id=f"next-{phase}", job_id=_JOB_ID))

    after_files = {
        path.relative_to(job_path).as_posix(): path.read_bytes()
        for path in sorted(job_path.rglob("*"))
        if path.is_file() and path not in excluded
    }
    assert after_files == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries
    if replacement == "directory":
        assert prior_stage.is_dir()
    else:
        assert prior_stage.stat().st_size == prior_size
    if outside.exists():
        assert outside.read_bytes() == valid_payload


@pytest.mark.asyncio
async def test_active_integrity_failure_precedes_orphan_stage_cleanup(
    tmp_path: Path,
) -> None:
    _repository, job_path, store, key, _canonical = await _active_two_report_history(
        tmp_path
    )
    orphan = job_path / "reports" / f"{_STAGE_PREFIX}{'e' * 64}{_STAGE_SUFFIX}"
    orphan.write_bytes(b"unreferenced but unchanged on integrity rejection")
    _write_derived_b_head(job_path, key=key, sequence=3, target="latest")
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="conflict|canonical|HEAD"):
        await store.store_report(Report(id="c", job_id=_JOB_ID))

    assert orphan.is_file()
    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
async def test_pending_manifest_failure_precedes_orphan_stage_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(id="legacy", job_id=_JOB_ID)
    legacy_path = _write_genuine_legacy(job_path, legacy)
    candidate = Report(id="candidate", job_id=_JOB_ID)
    await _interrupt_first_commit_before_active(
        monkeypatch,
        store,
        job_path,
        candidate,
    )
    orphan = job_path / "reports" / f"{_STAGE_PREFIX}{'e' * 64}{_STAGE_SUFFIX}"
    orphan.write_bytes(b"unreferenced but unchanged on manifest rejection")
    legacy_path.write_bytes(legacy_path.read_bytes() + b" ")
    before = _file_snapshot(job_path)

    with pytest.raises(ReportHeadIntegrityError, match="manifest|legacy"):
        await FindingStore(job_path).store_report(candidate)

    assert orphan.is_file()
    assert _file_snapshot(job_path) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["keyless", "active"])
@pytest.mark.parametrize("unsafe_kind", ["directory", "hardlink"])
async def test_orphan_cleanup_preflights_every_candidate_before_first_unlink(
    tmp_path: Path,
    phase: Literal["keyless", "active"],
    unsafe_kind: Literal["directory", "hardlink"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    if phase == "active":
        await store.store_report(Report(id="a", job_id=_JOB_ID))
    reports_path = job_path / "reports"
    safe_orphan = reports_path / f"{_STAGE_PREFIX}{'1' * 64}{_STAGE_SUFFIX}"
    unsafe_orphan = reports_path / f"{_STAGE_PREFIX}{'2' * 64}{_STAGE_SUFFIX}"
    safe_orphan.write_bytes(b"safe orphan must survive rejected cleanup")
    outside = tmp_path / f"outside-orphan-{phase}-{unsafe_kind}"
    outside.write_bytes(b"outside orphan bytes")
    if unsafe_kind == "directory":
        unsafe_orphan.mkdir()
    else:
        os.link(outside, unsafe_orphan)
    if phase == "keyless":
        _provision_report_transaction_lock(job_path)
    before_files = _file_snapshot(job_path)
    before_entries = {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    }

    with pytest.raises(UnsafePathError):
        await store.store_report(Report(id="candidate", job_id=_JOB_ID))

    assert safe_orphan.is_file()
    assert _file_snapshot(job_path) == before_files
    assert {
        path.relative_to(job_path).as_posix() for path in job_path.rglob("*")
    } == before_entries
    assert outside.read_bytes() == b"outside orphan bytes"


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["exact", "latest", "store"])
async def test_oversized_stable_projection_recovers_from_canonical_stage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    surface: Literal["exact", "latest", "store"],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    canonical = Report(id="active", job_id=_JOB_ID)
    stage = await _interrupt_after_active_before_stable(
        monkeypatch,
        store,
        job_path,
        canonical,
    )
    stable = _report_path(job_path, canonical.id)
    with stable.open("wb") as handle:
        handle.seek(MAX_STORED_REPORT_BYTES)
        handle.write(b"x")
    assert stable.stat().st_size == MAX_STORED_REPORT_BYTES + 1

    if surface == "exact":
        restored = await FindingStore(job_path).get_report(canonical.id)
        assert restored is not None and restored.id == canonical.id
        assert stage.is_file()
        assert stable.stat().st_size == MAX_STORED_REPORT_BYTES + 1
    elif surface == "latest":
        restored = await FindingStore(job_path).get_latest_report()
        assert restored is not None and restored.id == canonical.id
        assert stage.is_file()
        assert stable.stat().st_size == MAX_STORED_REPORT_BYTES + 1
    else:
        await FindingStore(job_path).store_report(Report(id="next", job_id=_JOB_ID))
        repaired = json.loads(stable.read_bytes())
        assert repaired["id"] == canonical.id
        assert not stage.exists()
        latest = await FindingStore(job_path).get_latest_report()
        assert latest is not None and latest.id == "next"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "boundary",
    ["pending", "stage", "active", "stable", "exact", "latest"],
)
@pytest.mark.parametrize("timing", ["before", "after"])
async def test_atomic_commit_error_visibility_follows_durable_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    boundary: _WriteBoundary,
    timing: _FaultTiming,
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy = Report(
        id="legacy",
        job_id=_JOB_ID,
        seed_urls=["https://legacy.example.test/"],
    )
    _write_genuine_legacy(job_path, legacy)
    candidate = Report(
        id="candidate",
        job_id=_JOB_ID,
        seed_urls=["https://candidate.example.test/"],
    )
    original, observed = _install_atomic_write_fault(
        monkeypatch,
        job_path,
        report_id=candidate.id,
        boundary=boundary,
        timing=timing,
    )

    if timing == "before":
        with pytest.raises(AtomicCommitError):
            await store.store_report(candidate)
    else:
        path = await store.store_report(candidate)
        assert path == _report_path(job_path, candidate.id)
    monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
    assert len(observed) == 1

    committed = timing == "after" or boundary in {"stable", "exact", "latest"}
    restarted = FindingStore(job_path)
    candidate_view = await restarted.get_report(candidate.id)
    latest = await restarted.get_latest_report()
    snapshot = await repository.get_report_snapshot(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    )
    generation = await repository.get_report_generation(
        _JOB_ID,
        _PRINCIPAL,
        candidate.id,
    )
    if committed:
        assert candidate_view is not None and candidate_view.seed_urls == candidate.seed_urls
        assert latest is not None and latest.id == candidate.id
        assert snapshot is not None and snapshot[0].id == candidate.id
        assert generation is not None
        assert await restarted.list_reports() == [candidate.id]
    else:
        legacy_view = await restarted.get_report(legacy.id)
        assert candidate_view is None
        assert latest is not None and latest.id == legacy.id
        assert legacy_view is not None and legacy_view.seed_urls == legacy.seed_urls
        assert snapshot is None
        assert generation is None
        assert await restarted.list_reports() == [legacy.id]


@pytest.mark.asyncio
@pytest.mark.parametrize("timing", ["before", "after"])
async def test_atomic_cleanup_error_uses_durable_unlink_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timing: _FaultTiming,
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    baseline = Report(
        id="baseline",
        job_id=_JOB_ID,
        seed_urls=["https://baseline.example.test/"],
    )
    await store.store_report(baseline)
    orphan = job_path / "reports" / f"{_STAGE_PREFIX}{'e' * 64}{_STAGE_SUFFIX}"
    orphan.write_bytes(b"old-unreferenced-stage")
    candidate = Report(id="candidate", job_id=_JOB_ID)
    original_unlink = AtomicFileTransaction.unlink
    observed: list[Path] = []

    def fail_cleanup(transaction: AtomicFileTransaction, path: Path) -> bool:
        if path != orphan:
            return original_unlink(transaction, path)
        observed.append(path)
        if timing == "after":
            original_unlink(transaction, path)
        raise AtomicCommitError(
            path,
            operation="unlink",
            cause=OSError(f"forced {timing} cleanup unlink"),
        )

    monkeypatch.setattr(AtomicFileTransaction, "unlink", fail_cleanup)
    if timing == "before":
        with pytest.raises(AtomicCommitError):
            await store.store_report(candidate)
    else:
        await store.store_report(candidate)
    assert observed == [orphan]

    latest = await FindingStore(job_path).get_latest_report()
    if timing == "before":
        assert orphan.is_file()
        assert latest is not None and latest.id == baseline.id
    else:
        assert not orphan.exists()
        assert latest is not None and latest.id == candidate.id


def test_report_directory_and_pending_manifest_configured_limits_are_fixed() -> None:
    assert MAX_REPORT_DIRECTORY_ENTRIES == 16_384
    assert MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES == 4_096
    assert MAX_PENDING_LEGACY_REPORTS == 4_096
    assert MAX_PENDING_LEGACY_BYTES == MAX_STORED_REPORT_BYTES == 64 * 1024 * 1024
    assert MAX_PENDING_MANIFEST_CANONICAL_BYTES == 1024 * 1024


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_pending_manifest_report_count_exact_and_plus_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    count = MAX_PENDING_LEGACY_REPORTS + extra
    for index in range(count):
        _report_path(job_path, f"r{index:04d}").write_bytes(b"x")

    if extra == 0:
        original, observed = _install_replace_failure(
            monkeypatch,
            lambda path: (
                path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
            ),
            message="stop after exact-count manifest",
        )
        with pytest.raises(OSError, match="exact-count"):
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
        assert len(observed) == 1
        assert (job_path / _STATE_NAME).is_file()
    else:
        with pytest.raises(ReportHeadIntegrityError, match="eligible entry limit|report limit"):
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        assert not (job_path / _STATE_NAME).exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_pending_manifest_aggregate_bytes_exact_and_plus_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    first_size = MAX_PENDING_LEGACY_BYTES // 2
    second_size = MAX_PENDING_LEGACY_BYTES - first_size + extra
    for report_id, size in (("first", first_size), ("second", second_size)):
        with _report_path(job_path, report_id).open("wb") as handle:
            handle.truncate(size)

    if extra == 0:
        original, observed = _install_replace_failure(
            monkeypatch,
            lambda path: (
                path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
            ),
            message="stop after exact-byte manifest",
        )
        with pytest.raises(OSError, match="exact-byte"):
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
        assert len(observed) == 1
        assert (job_path / _STATE_NAME).is_file()
    else:
        with pytest.raises(ReportHeadIntegrityError, match="byte limit"):
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        assert not (job_path / _STATE_NAME).exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_pending_manifest_canonical_bytes_exact_and_plus_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    legacy_paths = [
        _write_genuine_legacy(
            job_path,
            Report(id=f"legacy-{index}", job_id=_JOB_ID),
        )
        for index in range(3)
    ]
    canonical_size = _manifest_canonical_size(legacy_paths)
    monkeypatch.setattr(
        finding_store_module,
        "MAX_PENDING_MANIFEST_CANONICAL_BYTES",
        canonical_size - extra,
    )

    if extra == 0:
        original, observed = _install_replace_failure(
            monkeypatch,
            lambda path: (
                path.name.startswith(_STAGE_PREFIX) and path.name.endswith(_STAGE_SUFFIX)
            ),
            message="stop after exact-canonical manifest",
        )
        with pytest.raises(OSError, match="exact-canonical"):
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        monkeypatch.setattr(atomic_module, "_replace_with_writer", original)
        assert len(observed) == 1
        assert (job_path / _STATE_NAME).is_file()
    else:
        with pytest.raises(ReportHeadIntegrityError, match="canonical byte limit"):
            await store.store_report(Report(id="candidate", job_id=_JOB_ID))
        assert not (job_path / _STATE_NAME).exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_total_directory_entry_limit_stops_enumeration_at_boundary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    reports_path = job_path / "reports"
    injected_limit = 3
    synthetic = [reports_path / f"noise-{index}.tmp" for index in range(5)]
    yielded: list[Path] = []
    original_iterdir = Path.iterdir

    def controlled_iterdir(path: Path) -> Iterator[Path]:
        if path != reports_path:
            return original_iterdir(path)

        def entries() -> Iterator[Path]:
            for item in synthetic[: injected_limit + extra]:
                yielded.append(item)
                yield item

        return entries()

    monkeypatch.setattr(finding_store_module, "MAX_REPORT_DIRECTORY_ENTRIES", injected_limit)
    monkeypatch.setattr(Path, "iterdir", controlled_iterdir)
    if extra == 0:
        assert await store.list_reports() == []
    else:
        with pytest.raises(ReportHeadIntegrityError, match="directory.*entry limit"):
            await store.list_reports()
    assert len(yielded) == injected_limit + extra


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, 1], ids=["exact", "plus-one"])
async def test_eligible_directory_limit_is_gathered_before_sort_or_stat(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    extra: Literal[0, 1],
) -> None:
    _repository, job_path, store = _owned_uninitialized_store(tmp_path)
    injected_limit = 2
    for index in range(injected_limit + extra):
        _write_genuine_legacy(
            job_path,
            Report(id=f"eligible-{index}", job_id=_JOB_ID),
        )
    monkeypatch.setattr(
        finding_store_module,
        "MAX_REPORT_DIRECTORY_ELIGIBLE_ENTRIES",
        injected_limit,
    )
    if extra == 0:
        assert await store.list_reports() == ["eligible-0", "eligible-1"]
        return

    def forbidden_stat(_path: Path) -> os.stat_result:
        raise AssertionError("eligible paths were sorted/stat-ed before the gather cap")

    monkeypatch.setattr(finding_store_module, "safe_regular_file_stat", forbidden_stat)
    with pytest.raises(ReportHeadIntegrityError, match="eligible entry limit"):
        await store.list_reports()


@pytest.mark.asyncio
@pytest.mark.parametrize("surface", ["store", "repository"])
async def test_report_listing_is_offloaded_and_event_loop_heartbeat_continues(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    surface: Literal["store", "repository"],
) -> None:
    repository, job_path, store = _owned_uninitialized_store(tmp_path)
    entered = threading.Event()
    release = threading.Event()
    worker_threads: list[int] = []
    main_thread = threading.get_ident()

    def blocking_list(
        selected_job_path: Path,
        *,
        expected_job_id: str | None = None,
    ) -> list[str]:
        assert selected_job_path == job_path
        assert expected_job_id in {None, _JOB_ID}
        worker_threads.append(threading.get_ident())
        entered.set()
        if not release.wait(5):
            raise AssertionError("event-loop heartbeat did not release the listing worker")
        return ["synthetic-report"]

    if surface == "store":
        monkeypatch.setattr(
            finding_store_module,
            "list_visible_report_ids",
            blocking_list,
        )
        task = asyncio.create_task(store.list_reports())
    else:
        monkeypatch.setattr(
            job_repository_module,
            "list_visible_report_ids",
            blocking_list,
        )
        task = asyncio.create_task(
            repository.list_report_ids(_JOB_ID, _PRINCIPAL)
        )

    try:
        for _ in range(1_000):
            if entered.is_set():
                break
            await asyncio.sleep(0)
        assert entered.is_set()
        heartbeat_ticks = 0
        for _ in range(20):
            heartbeat_ticks += 1
            await asyncio.sleep(0)
        assert heartbeat_ticks == 20
        assert not task.done()
    finally:
        release.set()

    assert await asyncio.wait_for(task, timeout=5) == ["synthetic-report"]
    assert worker_threads and all(thread_id != main_thread for thread_id in worker_threads)
