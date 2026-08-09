from __future__ import annotations

import errno
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Literal

import pytest

import bundleInspector.storage.atomic as atomic_module
from bundleInspector.storage.atomic import (
    AtomicCommitError,
    AtomicFileTransaction,
    UnsafePathError,
    atomic_file_transaction,
    atomic_read_bytes,
)

Operation = Literal["read_bytes", "write_bytes", "unlink"]
LinkKind = Literal["hardlink", "symlink"]
MaterializedLinkKind = Literal["hardlink", "symlink", "simulated-reparse"]
Scope = Literal["reports", "job"]

_OPERATIONS: tuple[Operation, ...] = ("read_bytes", "write_bytes", "unlink")


def _invoke(
    transaction: AtomicFileTransaction,
    operation: Operation,
    path: Path,
) -> bytes | bool | None:
    if operation == "read_bytes":
        return transaction.read_bytes(path, max_bytes=64)
    if operation == "write_bytes":
        transaction.write_bytes(path, b"replacement")
        return None
    return transaction.unlink(path)


def _make_link(
    kind: LinkKind,
    link: Path,
    target: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> MaterializedLinkKind:
    if kind == "hardlink":
        try:
            os.link(target, link)
        except OSError as exc:
            raise AssertionError("hard-link creation failed") from exc
        return "hardlink"
    try:
        link.symlink_to(target)
    except (NotImplementedError, OSError) as symlink_error:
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


def test_cross_parent_transaction_allows_direct_children_of_both_directories(
    tmp_path: Path,
) -> None:
    job_path = tmp_path / "job"
    reports_path = job_path / "reports"
    reports_path.mkdir(parents=True)
    report_path = reports_path / "report.json"
    state_path = job_path / ".report-head-key"

    with atomic_file_transaction(
        reports_path / ".report-transaction-v1",
        include_parent_directory=True,
    ) as transaction:
        transaction.write_bytes(report_path, b"report")
        transaction.write_bytes(state_path, b"state")

        assert transaction.read_bytes(report_path, max_bytes=6) == b"report"
        assert transaction.read_bytes(state_path, max_bytes=5) == b"state"

    assert report_path.read_bytes() == b"report"
    assert state_path.read_bytes() == b"state"


@pytest.mark.parametrize("operation", _OPERATIONS)
def test_default_transaction_excludes_the_job_root_child(
    tmp_path: Path,
    operation: Operation,
) -> None:
    job_path = tmp_path / "job"
    reports_path = job_path / "reports"
    reports_path.mkdir(parents=True)
    state_path = job_path / ".report-head-key"
    state_path.write_bytes(b"original")

    with atomic_file_transaction(
        reports_path / ".report-transaction-v1"
    ) as transaction:
        with pytest.raises(
            ValueError,
            match="outside its allowlisted directories",
        ):
            _invoke(transaction, operation, state_path)

    assert state_path.read_bytes() == b"original"


@pytest.mark.parametrize("operation", _OPERATIONS)
def test_cross_parent_transaction_rejects_all_non_direct_children(
    tmp_path: Path,
    operation: Operation,
) -> None:
    job_path = tmp_path / "job"
    reports_path = job_path / "reports"
    reports_path.mkdir(parents=True)
    rejected_paths = {
        "sibling-job": tmp_path / "sibling-job" / "outside.bin",
        "grandparent": tmp_path / "outside.bin",
        "nested-descendant": reports_path / "nested" / "outside.bin",
        "lexical-dotdot": reports_path / ".." / "lexical-dotdot.bin",
    }
    for path in rejected_paths.values():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"original")
    assert ".." in rejected_paths["lexical-dotdot"].parts

    with atomic_file_transaction(
        reports_path / ".report-transaction-v1",
        include_parent_directory=True,
    ) as transaction:
        for path in rejected_paths.values():
            with pytest.raises(
                ValueError,
                match="outside its allowlisted directories",
            ):
                _invoke(transaction, operation, path)

    assert all(path.read_bytes() == b"original" for path in rejected_paths.values())


@pytest.mark.parametrize("scope", ("reports", "job"))
@pytest.mark.parametrize("kind", ("hardlink", "symlink"))
@pytest.mark.parametrize("operation", _OPERATIONS)
def test_cross_parent_transaction_rejects_existing_link_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scope: Scope,
    kind: LinkKind,
    operation: Operation,
) -> None:
    job_path = tmp_path / "job"
    reports_path = job_path / "reports"
    reports_path.mkdir(parents=True)
    outside_path = tmp_path / f"outside-{scope}-{kind}-{operation}.bin"
    target_directory = reports_path if scope == "reports" else job_path
    target_path = target_directory / f"linked-{operation}.bin"
    outside_path.write_bytes(b"outside")
    materialized_kind = _make_link(kind, target_path, outside_path, monkeypatch)

    with atomic_file_transaction(
        reports_path / ".report-transaction-v1",
        include_parent_directory=True,
    ) as transaction:
        with pytest.raises(UnsafePathError, match="unsafe persistent file"):
            _invoke(transaction, operation, target_path)

    assert outside_path.read_bytes() == b"outside"
    assert os.path.lexists(target_path)
    if materialized_kind == "hardlink":
        assert os.lstat(target_path).st_nlink >= 2
    elif materialized_kind == "symlink":
        assert target_path.is_symlink()
    else:
        assert atomic_module._is_reparse_point(atomic_module.os.lstat(target_path))


def test_transaction_unlink_handles_missing_and_direct_regular_children(
    tmp_path: Path,
) -> None:
    job_path = tmp_path / "job"
    reports_path = job_path / "reports"
    reports_path.mkdir(parents=True)
    report_path = reports_path / "report.json"
    state_path = job_path / ".report-head-key"

    with atomic_file_transaction(
        reports_path / ".report-transaction-v1",
        include_parent_directory=True,
    ) as transaction:
        assert transaction.unlink(report_path) is False
        assert transaction.unlink(state_path) is False

        transaction.write_bytes(report_path, b"report")
        transaction.write_bytes(state_path, b"state")
        assert transaction.unlink(report_path) is True
        assert transaction.unlink(state_path) is True
        assert transaction.unlink(report_path) is False
        assert transaction.unlink(state_path) is False

    assert not os.path.lexists(report_path)
    assert not os.path.lexists(state_path)


def test_unlink_distinguishes_pre_mutation_rejection_from_post_mutation_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reports_path = tmp_path / "job" / "reports"
    reports_path.mkdir(parents=True)
    pre_mutation_path = reports_path / "directory-target"
    post_mutation_path = reports_path / "regular-target.bin"
    pre_mutation_path.mkdir()
    post_mutation_path.write_bytes(b"payload")
    injected = OSError(
        errno.EIO,
        "injected parent-directory fsync failure",
        str(reports_path),
    )
    fsync_calls: list[Path] = []

    def fail_parent_fsync(directory: Path) -> None:
        fsync_calls.append(directory)
        raise injected

    monkeypatch.setattr(atomic_module, "_fsync_parent_directory", fail_parent_fsync)

    with atomic_file_transaction(
        reports_path / ".report-transaction-v1"
    ) as transaction:
        with pytest.raises(UnsafePathError, match="not a regular file"):
            transaction.unlink(pre_mutation_path)
        assert pre_mutation_path.is_dir()

        with pytest.raises(AtomicCommitError, match="committed") as exc_info:
            transaction.unlink(post_mutation_path)
        assert exc_info.value.operation == "unlink"
        assert exc_info.value.cause is injected
        assert exc_info.value.filename == str(post_mutation_path)

        with pytest.raises(FileNotFoundError):
            transaction.read_bytes(post_mutation_path, max_bytes=64)
        assert transaction.unlink(post_mutation_path) is False

    assert fsync_calls == [reports_path]
    assert pre_mutation_path.is_dir()
    assert not os.path.lexists(post_mutation_path)
    with pytest.raises(FileNotFoundError):
        atomic_read_bytes(post_mutation_path)
