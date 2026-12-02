"""WP-Z Z-2: a serialized atomic replacement survives a transiently held Windows file.

A scanner, indexer or backup agent that briefly opens the destination or the prepared temporary
file without delete sharing makes MoveFileExW fail with ERROR_ACCESS_DENIED (5) or
ERROR_SHARING_VIOLATION (32); the failed call changes neither name. A writer that holds the
cooperative path lock retries exactly those two errors a bounded number of times with jittered
backoff. Every other error, a persistent transient error after the bound, and any refusal outside
the path lock (where it can be a competing lock-free publisher) are raised as before.
"""

from __future__ import annotations

import errno
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from bundleInspector.storage import atomic


class _MoveFileScript:
    """Replays MoveFileExW outcomes; `None` delegates to the real call (Windows only)."""

    def __init__(self, outcomes: list[int | None]) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[tuple[str, str, int]] = []

    def __call__(self, source: str, destination: str, flags: int) -> tuple[bool, int]:
        self.calls.append((source, destination, flags))
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if outcome is None:
            if os.name == "nt":
                return _NATIVE_MOVE_FILE_EX(source, destination, flags)
            os.replace(source, destination)
            return True, 0
        return False, outcome


_NATIVE_MOVE_FILE_EX = atomic._call_windows_move_file_ex


def _portable_error(error_code: int, path: Path) -> OSError:
    error = PermissionError(errno.EACCES, f"injected MoveFileExW error {error_code}", str(path))
    error.winerror = error_code
    return error


@pytest.fixture
def pauses(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    recorded: list[float] = []
    monkeypatch.setattr(atomic, "_replace_retry_pause", recorded.append)
    return recorded


@pytest.fixture
def portable_errors(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    if os.name != "nt":
        monkeypatch.setattr(atomic, "_windows_os_error", _portable_error)
    yield


def _locked_replace(source: Path, destination: Path) -> None:
    with atomic.atomic_file_transaction(destination):
        atomic._windows_replace(source, destination)


@pytest.mark.parametrize("error_code", [5, 32])
@pytest.mark.parametrize("failures", [1, 3, len(atomic._REPLACE_RETRY_DELAYS)])
def test_serialized_replace_succeeds_after_transient_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
    error_code: int,
    failures: int,
) -> None:
    source = tmp_path / "prepared.tmp"
    source.write_bytes(b"after")
    destination = tmp_path / "state.json"
    destination.write_bytes(b"before")
    script = _MoveFileScript([error_code] * failures + [None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    _locked_replace(source, destination)

    assert destination.read_bytes() == b"after"
    assert not source.exists()
    assert len(script.calls) == failures + 1
    assert {call[2] for call in script.calls} == {
        atomic._MOVEFILE_REPLACE_EXISTING | atomic._MOVEFILE_WRITE_THROUGH
    }
    assert pauses == list(atomic._REPLACE_RETRY_DELAYS[:failures])


@pytest.mark.parametrize("error_code", [5, 32])
def test_persistent_transient_error_raises_after_the_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
    portable_errors: None,
    error_code: int,
) -> None:
    source = tmp_path / "prepared.tmp"
    source.write_bytes(b"after")
    destination = tmp_path / "state.json"
    destination.write_bytes(b"before")
    attempts = len(atomic._REPLACE_RETRY_DELAYS) + 1
    script = _MoveFileScript([error_code] * (attempts + 5))
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    with pytest.raises(PermissionError) as caught:
        _locked_replace(source, destination)

    assert getattr(caught.value, "winerror", None) == error_code
    assert caught.value.filename == str(destination)
    assert len(script.calls) == attempts
    assert pauses == list(atomic._REPLACE_RETRY_DELAYS)
    assert destination.read_bytes() == b"before"
    assert source.read_bytes() == b"after"


@pytest.mark.parametrize("error_code", [2, 3, 17, 33, 183, 1224, 1234])
def test_non_transient_error_raises_on_the_first_attempt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
    error_code: int,
) -> None:
    expected = OSError(errno.EIO, "injected", "state.json")
    observed: list[int] = []

    def make_error(code: int, path: Path) -> OSError:
        observed.append(code)
        return expected

    script = _MoveFileScript([error_code, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)
    monkeypatch.setattr(atomic, "_windows_os_error", make_error)
    destination = tmp_path / "state.json"

    with pytest.raises(OSError) as caught:
        _locked_replace(tmp_path / "prepared.tmp", destination)

    assert caught.value is expected
    assert observed == [error_code]
    assert len(script.calls) == 1
    assert pauses == []


@pytest.mark.parametrize("error_code", [5, 32])
def test_unserialized_replace_is_not_retried(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
    portable_errors: None,
    error_code: int,
) -> None:
    # Outside the path lock the refusal can come from a competing lock-free publisher, whose
    # contract is to propagate it (test_atomic_text_chunks).
    script = _MoveFileScript([error_code, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    with pytest.raises(PermissionError) as caught:
        atomic._windows_replace(tmp_path / "prepared.tmp", tmp_path / "report.json")

    assert getattr(caught.value, "winerror", None) == error_code
    assert len(script.calls) == 1
    assert pauses == []


def test_destination_is_revalidated_before_every_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "prepared.tmp"
    source.write_bytes(b"after")
    destination = tmp_path / "state.json"
    destination.write_bytes(b"before")
    other = tmp_path / "other.json"
    script = _MoveFileScript([5, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    def link_destination_during_pause(_delay: float) -> None:
        try:
            other.hardlink_to(destination)
        except OSError:
            pytest.skip("hard links unavailable")

    monkeypatch.setattr(atomic, "_replace_retry_pause", link_destination_during_pause)

    with pytest.raises(atomic.UnsafePathError, match="link count"):
        _locked_replace(source, destination)

    assert len(script.calls) == 1
    assert destination.read_bytes() == other.read_bytes() == b"before"
    assert source.read_bytes() == b"after"


def test_destination_removed_during_a_pause_is_created_by_the_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "prepared.tmp"
    source.write_bytes(b"after")
    destination = tmp_path / "state.json"
    destination.write_bytes(b"before")
    script = _MoveFileScript([32, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)
    monkeypatch.setattr(atomic, "_replace_retry_pause", lambda _delay: destination.unlink())

    _locked_replace(source, destination)

    assert destination.read_bytes() == b"after"
    assert len(script.calls) == 2


@pytest.mark.parametrize("jitter", [0.0, 0.25, 0.5, 0.999999])
def test_retry_pause_is_jittered_within_half_to_one_and_a_half_times_the_delay(
    jitter: float,
) -> None:
    slept: list[float] = []

    atomic._replace_retry_pause(0.2, jitter=lambda: jitter, sleep=slept.append)

    assert slept == [pytest.approx(0.2 * (0.5 + jitter))]
    assert 0.1 <= slept[0] < 0.3


def test_retry_schedule_is_bounded_and_increasing() -> None:
    delays = atomic._REPLACE_RETRY_DELAYS

    assert 0 < len(delays) <= 8
    assert all(0 < first < second for first, second in zip(delays, delays[1:], strict=False))
    assert sum(delays) * 1.5 < 2.0
    assert atomic._TRANSIENT_REPLACE_ERRORS == frozenset({5, 32})


_WINDOWS_ONLY = pytest.mark.skipif(os.name != "nt", reason="native MoveFileExW replacement path")


@_WINDOWS_ONLY
@pytest.mark.parametrize("error_code", [5, 32])
def test_atomic_write_bytes_commits_after_a_transient_denial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
    error_code: int,
) -> None:
    target = tmp_path / "checkpoint.json"
    atomic.atomic_write_bytes(target, b"before")
    script = _MoveFileScript([error_code, error_code, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    atomic.atomic_write_bytes(target, b"after")

    assert target.read_bytes() == b"after"
    assert len(script.calls) == 3
    assert pauses == list(atomic._REPLACE_RETRY_DELAYS[:2])
    assert not list(tmp_path.glob("*.tmp"))


@_WINDOWS_ONLY
def test_atomic_write_bytes_persistent_denial_keeps_previous_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
) -> None:
    target = tmp_path / "checkpoint.json"
    atomic.atomic_write_bytes(target, b"before")
    script = _MoveFileScript([5] * 20)
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    with pytest.raises(PermissionError) as caught:
        atomic.atomic_write_bytes(target, b"after")

    assert getattr(caught.value, "winerror", None) == 5
    assert caught.value.filename == str(target)
    assert len(script.calls) == len(atomic._REPLACE_RETRY_DELAYS) + 1
    assert target.read_bytes() == b"before"
    assert not list(tmp_path.glob("*.tmp"))


@_WINDOWS_ONLY
def test_atomic_update_bytes_retries_inside_its_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
) -> None:
    target = tmp_path / "state.json"
    atomic.atomic_write_bytes(target, b"1")
    script = _MoveFileScript([32, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    assert atomic.atomic_update_bytes(target, lambda current: current + b"2") == b"12"

    assert target.read_bytes() == b"12"
    assert pauses == [atomic._REPLACE_RETRY_DELAYS[0]]


@_WINDOWS_ONLY
def test_lock_free_publisher_still_propagates_the_first_denial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pauses: list[float],
) -> None:
    target = tmp_path / "report.json"
    atomic.atomic_publish_text(target, "before")
    script = _MoveFileScript([5, None])
    monkeypatch.setattr(atomic, "_call_windows_move_file_ex", script)

    with pytest.raises(PermissionError) as caught:
        atomic.atomic_publish_text(target, "after")

    assert getattr(caught.value, "winerror", None) == 5
    assert len(script.calls) == 1
    assert pauses == []
    assert target.read_text(encoding="utf-8") == "before"
    assert not list(tmp_path.glob("*.tmp"))
