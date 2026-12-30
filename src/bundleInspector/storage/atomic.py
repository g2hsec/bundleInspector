"""Small cross-process atomic file-write helpers used by persistent stores."""

from __future__ import annotations

import errno
import hashlib
import os
import random
import stat
import tempfile
import threading
import time
from collections.abc import Callable, Generator, Iterable, Iterator
from contextlib import contextmanager
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO, Literal, cast

if TYPE_CHECKING:
    from bundleInspector.core.windows_platform_types import WindowsCRT, WindowsCTypes

_LOCK_SHARD_COUNT = 64
_LOCK_FILE_PREFIX = ".bundleinspector-lock-"
# A write stages its bytes in a unique sibling ``<prefix><random><suffix>`` (``tempfile.mkstemp``)
# before replacing the destination. A directory that checks entry names while writes may be in
# flight recognizes this name instead of reading it as an unknown file.
STAGING_FILE_PREFIX = ".bi-"
STAGING_FILE_SUFFIX = ".tmp"
_MOVEFILE_REPLACE_EXISTING = 0x00000001
_MOVEFILE_WRITE_THROUGH = 0x00000008
# MoveFileExW last-error codes a scanner, indexer or backup agent causes while it briefly holds
# the destination or the prepared temporary file open without delete sharing. Every other error
# is final on the first attempt.
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_TRANSIENT_REPLACE_ERRORS = frozenset({_ERROR_ACCESS_DENIED, _ERROR_SHARING_VIOLATION})
# Pause before each retry of a serialized replacement (seconds, before jitter): at most seven
# retries and about 1.1 s in total, so a held file cannot stall the path lock for long.
_REPLACE_RETRY_DELAYS = (0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.5)


class _PathLockState(threading.local):
    active_path: Path | None = None


_PATH_LOCK_STATE = _PathLockState()


class UnsafePathError(OSError):
    """A persistent path failed the no-link, regular-file safety contract."""


class AtomicLockReentryError(RuntimeError):
    """An atomic callback attempted to acquire a second path lock on the same thread."""


class AtomicCommitError(OSError):
    """A namespace change committed before post-commit verification or durability failed."""

    def __init__(
        self,
        path: Path,
        *,
        operation: Literal["replace", "unlink"],
        cause: Exception,
    ) -> None:
        error_number = cause.errno if isinstance(cause, OSError) and cause.errno else errno.EIO
        super().__init__(
            error_number,
            f"atomic {operation} committed but post-commit processing failed: {cause}",
            str(path),
        )
        self.operation = operation
        self.cause = cause


class AtomicReadLimitError(ValueError):
    """A persistent file exceeded a caller-supplied lock-held read limit."""

    def __init__(self, path: Path, *, max_bytes: int) -> None:
        super().__init__(
            f"persistent file exceeds the {max_bytes}-byte read limit: {path}"
        )
        self.path = path
        self.max_bytes = max_bytes


class AtomicRepairValidationError(ValueError):
    """A caller with authoritative replacement bytes rejected the current file."""


class AtomicRepairCancelledError(RuntimeError):
    """A cooperative repair was cancelled before its mutation point."""


class AtomicFileTransaction:
    """Lock-held operations over sibling persistent files.

    Instances are yielded only by :func:`atomic_file_transaction`. Methods deliberately
    bypass nested path locks because the transaction already owns the shared lock.
    """

    __slots__ = ("_allowed_directories", "_lock_target")

    def __init__(
        self,
        lock_target: Path,
        *,
        include_parent_directory: bool = False,
        additional_directories: Iterable[Path] = (),
    ) -> None:
        directory = lock_target.parent
        allowed = [directory, *additional_directories]
        if include_parent_directory:
            parent = directory.parent
            if parent == directory:
                raise ValueError("atomic transaction directory has no distinct parent")
            allowed.append(parent)
        self._allowed_directories = frozenset(allowed)
        self._lock_target = lock_target

    def _validate_lock_target(self, path: Path) -> None:
        if path != self._lock_target:
            raise ValueError("atomic transaction lock target does not match path")

    def _validate_child(self, path: Path) -> None:
        if path.parent not in self._allowed_directories:
            raise ValueError("atomic transaction path is outside its allowlisted directories")

    def read_bytes(self, path: Path, *, max_bytes: int) -> bytes:
        """Read one safe regular child with a strict allocation ceiling."""
        self._validate_child(path)
        return _read_existing_regular_bytes_bounded(path, max_bytes=max_bytes)

    def iter_bytes(self, path: Path, *, max_bytes: int) -> Generator[bytes, None, None]:
        """Read a safe child in bounded chunks; exhaust inside the transaction.

        The final identity and size checks must succeed before a consumer uses
        the content as a validated snapshot. Closing the iterator releases its
        handle without claiming that validation completed.
        """
        self._validate_child(path)
        yield from _iter_existing_regular_bytes_bounded(path, max_bytes=max_bytes)

    def refresh(self, path: Path) -> None:
        """Mark one existing safe regular child as recently used without changing its bytes."""
        self._validate_child(path)
        with _open_existing_regular_handle(path, writable=True) as handle:
            _touch_open_file(handle)
            _verify_regular_identity(path, handle.fileno())

    def write_bytes(self, path: Path, payload: bytes) -> None:
        """Atomically replace one safe regular child while the transaction lock is held."""
        self._validate_child(path)
        _write_payload_locked(path, payload)

    def write_chunks(self, path: Path, chunks: Iterable[bytes]) -> None:
        """Replace one child from bounded chunks under the existing transaction lock."""
        self._validate_child(path)

        def write(handle: BinaryIO) -> None:
            for chunk in chunks:
                if type(chunk) is not bytes:
                    raise TypeError("atomic byte chunks must be bytes")
                for offset in range(0, len(chunk), 64 * 1024):
                    handle.write(chunk[offset:offset + 64 * 1024])

        _replace_with_writer(path, write)

    def matches_chunks(self, path: Path, chunks: Iterable[bytes], *, max_bytes: int) -> bool:
        """Compare exact bytes without allocating a whole post-commit readback."""
        self._validate_child(path)
        if type(max_bytes) is not int or max_bytes < 0:
            raise ValueError("max_bytes must be a non-negative integer")
        with _open_existing_regular_handle(path) as handle:
            size = 0
            matches = True
            for chunk in chunks:
                if type(chunk) is not bytes:
                    raise TypeError("atomic byte chunks must be bytes")
                for offset in range(0, len(chunk), 64 * 1024):
                    expected = chunk[offset:offset + 64 * 1024]
                    observed = handle.read(min(len(expected), max_bytes - size + 1))
                    size += len(observed)
                    if size > max_bytes:
                        _verify_regular_identity(path, handle.fileno())
                        raise AtomicReadLimitError(path, max_bytes=max_bytes)
                    matches = matches and observed == expected
            while remainder := handle.read(min(64 * 1024, max_bytes - size + 1)):
                matches = False
                size += len(remainder)
                if size > max_bytes:
                    _verify_regular_identity(path, handle.fileno())
                    raise AtomicReadLimitError(path, max_bytes=max_bytes)
            _verify_regular_identity(path, handle.fileno())
            return matches

    def unlink(self, path: Path) -> bool:
        """Delete one safe regular child while the transaction lock is held."""
        self._validate_child(path)
        return _unlink_if_locked(path, lambda _metadata: True)

    def unlink_if(
        self,
        path: Path,
        predicate: Callable[[os.stat_result], bool],
    ) -> bool:
        """Delete one safe regular child when its current metadata satisfies *predicate*."""
        self._validate_child(path)
        return _unlink_if_locked(path, predicate)

    def create_or_refresh_repair_bytes(
        self,
        path: Path,
        payload: bytes,
        validate_existing: Callable[[bytes], None],
        *,
        cancellation_requested: threading.Event | None = None,
    ) -> bool:
        """Create, refresh, or repair one child without acquiring a nested path lock."""
        self._validate_child(path)
        return _create_or_refresh_repair_locked(
            path,
            payload,
            validate_existing,
            cancellation_requested=cancellation_requested,
        )


class _WindowsFiles:
    """The Windows calls of this module, declared once.

    Every library handle and structure class that `ctypes` builds costs time, and it keeps the
    pointer type of each structure class for good.
    """

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        class Overlapped(ctypes.Structure):
            _fields_ = [
                ("Internal", ctypes.c_void_p),
                ("InternalHigh", ctypes.c_void_p),
                ("Offset", wintypes.DWORD),
                ("OffsetHigh", wintypes.DWORD),
                ("hEvent", wintypes.HANDLE),
            ]

        class FileTime(ctypes.Structure):
            _fields_ = [
                ("dwLowDateTime", wintypes.DWORD),
                ("dwHighDateTime", wintypes.DWORD),
            ]

        self.overlapped, self.file_time = Overlapped, FileTime
        kernel32 = cast("WindowsCTypes", ctypes).WinDLL("kernel32", use_last_error=True)
        handle, number = wintypes.HANDLE, wintypes.DWORD
        position, moment = ctypes.POINTER(Overlapped), ctypes.POINTER(FileTime)
        self.move = kernel32.MoveFileExW
        self.move.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, number]
        self.lock = kernel32.LockFileEx
        self.lock.argtypes = [handle, number, number, number, number, position]
        self.unlock = kernel32.UnlockFileEx
        self.unlock.argtypes = [handle, number, number, number, position]
        self.set_times = kernel32.SetFileTime
        self.set_times.argtypes = [handle, moment, moment, moment]
        for function in (self.move, self.lock, self.unlock, self.set_times):
            function.restype = wintypes.BOOL
        self.current_time = kernel32.GetSystemTimeAsFileTime
        self.current_time.argtypes = [moment]
        self.current_time.restype = None


@lru_cache(maxsize=1)
def _windows_files() -> _WindowsFiles:
    return _WindowsFiles()


def _call_windows_move_file_ex(
    source: str,
    destination: str,
    flags: int,
) -> tuple[bool, int]:
    """Call MoveFileExW and return its success state plus the captured last-error code."""
    import ctypes

    succeeded = bool(_windows_files().move(source, destination, flags))
    return succeeded, 0 if succeeded else cast("WindowsCTypes", ctypes).get_last_error()


def _windows_os_error(error_code: int, path: Path) -> OSError:
    import ctypes

    error = cast("WindowsCTypes", ctypes).WinError(error_code)
    error.filename = str(path)
    return error


def _replace_retry_pause(
    base_delay: float,
    *,
    jitter: Callable[[], float] = random.random,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Sleep ``base_delay`` scaled by a jitter factor in [0.5, 1.5) between replace attempts."""
    sleep(base_delay * (0.5 + jitter()))


def _windows_replace(source: str | Path, destination: Path) -> None:
    """Replace ``destination`` with ``source`` through one MoveFileExW rename.

    A failed MoveFileExW leaves both names unchanged, so a serialized writer (one that holds the
    cooperative path lock, which excludes every other cooperating writer and reader) retries a
    transient access-denied / sharing-violation error a bounded number of times, re-validating
    the destination before each attempt. Without the lock the refusal can be a competing
    publisher and is returned on the first attempt, as before. A persistent error raises the
    last attempt's error unchanged.
    """
    flags = _MOVEFILE_REPLACE_EXISTING | _MOVEFILE_WRITE_THROUGH
    serialized = _PATH_LOCK_STATE.active_path is not None
    retry_delays = iter(_REPLACE_RETRY_DELAYS if serialized else ())
    while True:
        succeeded, error_code = _call_windows_move_file_ex(
            os.fspath(source),
            os.fspath(destination),
            flags,
        )
        if succeeded:
            return
        delay = next(retry_delays, None) if error_code in _TRANSIENT_REPLACE_ERRORS else None
        if delay is None:
            raise _windows_os_error(error_code, destination)
        _replace_retry_pause(delay)
        try:
            existing = os.lstat(destination)
        except FileNotFoundError:
            continue
        _validate_regular_stat(existing, destination, kind="persistent file")


def _replace_path(source: str | Path, destination: Path) -> None:
    if os.name == "nt":
        _windows_replace(source, destination)
        return
    os.replace(source, destination)


def _windows_file_lock(
    handle: BinaryIO, *, unlock: bool = False, blocking: bool = True,
) -> None:
    """Acquire or release a one-byte Windows file lock, blocking by default."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    files = _windows_files()
    position = ctypes.byref(files.overlapped())
    os_handle = wintypes.HANDLE(cast("WindowsCRT", msvcrt).get_osfhandle(handle.fileno()))
    if unlock:
        succeeded = files.unlock(os_handle, 0, 1, 0, position)
    else:
        flags = 0x00000002 | (0 if blocking else 0x00000001)
        succeeded = files.lock(os_handle, flags, 0, 1, 0, position)
    if not succeeded:
        error = cast("WindowsCTypes", ctypes).get_last_error()
        raise OSError(error, cast("WindowsCTypes", ctypes).FormatError(error))


def _lock_file(handle: BinaryIO, *, blocking: bool = True) -> None:
    if os.name == "nt":
        _windows_file_lock(handle, blocking=blocking)
        return

    fcntl = import_module("fcntl")
    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))


def _unlock_file(handle: BinaryIO) -> None:
    if os.name == "nt":
        _windows_file_lock(handle, unlock=True)
        return

    fcntl = import_module("fcntl")
    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _read_only_lock_fallback_allowed(error: OSError) -> bool:
    return isinstance(error, PermissionError) or error.errno in {
        errno.EACCES,
        errno.EPERM,
        errno.EROFS,
    }


def _lock_path(path: Path) -> Path:
    """Map a payload to one of a bounded number of deterministic sibling lock shards."""
    canonical_name = path.name.casefold().encode("utf-8", "surrogatepass")
    digest = hashlib.blake2s(canonical_name, digest_size=2).digest()
    shard = int.from_bytes(digest, "big") % _LOCK_SHARD_COUNT
    return path.parent / f"{_LOCK_FILE_PREFIX}{shard:02x}"


def _unsafe_path_error(path: Path, kind: str, reason: str) -> UnsafePathError:
    return UnsafePathError(errno.EINVAL, f"unsafe {kind}: {reason}", str(path))


def _is_reparse_point(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(metadata, "st_file_attributes", 0) & reparse_flag)


def _validate_regular_stat(metadata: os.stat_result, path: Path, *, kind: str) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise _unsafe_path_error(path, kind, "path is not a regular file")
    if _is_reparse_point(metadata):
        raise _unsafe_path_error(path, kind, "path is a symbolic link or junction")
    if metadata.st_nlink != 1:
        raise _unsafe_path_error(path, kind, "path link count is not one")


def _validate_lock_stat(metadata: os.stat_result, path: Path) -> None:
    _validate_regular_stat(metadata, path, kind="lock sidecar")


def _unsafe_open_failure(
    path: Path,
    *,
    kind: str,
    error: OSError,
) -> UnsafePathError | None:
    """Classify an open failure as unsafe only when no-follow or current metadata proves it."""
    if error.errno == errno.ELOOP:
        return _unsafe_path_error(path, kind, "path became a symbolic link before open")
    try:
        metadata = os.lstat(path)
    except OSError:
        return None
    try:
        _validate_regular_stat(metadata, path, kind=kind)
    except UnsafePathError as unsafe:
        return unsafe
    return None


def _validate_existing_lock_path(path: Path) -> None:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return
    _validate_lock_stat(metadata, path)


def _verify_lock_identity(path: Path, file_descriptor: int) -> None:
    opened = os.fstat(file_descriptor)
    _validate_lock_stat(opened, path)
    try:
        current = os.lstat(path)
    except FileNotFoundError as exc:
        raise _unsafe_path_error(path, "lock sidecar", "path disappeared after open") from exc
    _validate_lock_stat(current, path)
    if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
        raise _unsafe_path_error(
            path,
            "lock sidecar",
            "opened file no longer matches its path",
        )


def _open_lock_handle(
    path: Path,
    *,
    writable: bool,
    create: bool,
) -> BinaryIO:
    _validate_existing_lock_path(path)
    flags = os.O_RDWR if writable else os.O_RDONLY
    if create:
        flags |= os.O_CREAT
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOINHERIT", 0)
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        file_descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        unsafe = _unsafe_open_failure(path, kind="lock sidecar", error=exc)
        if unsafe is not None:
            raise unsafe from exc
        raise
    try:
        _verify_lock_identity(path, file_descriptor)
        return os.fdopen(file_descriptor, "r+b" if writable else "rb")
    except BaseException:
        os.close(file_descriptor)
        raise


def _verify_regular_identity(path: Path, file_descriptor: int) -> os.stat_result:
    opened = os.fstat(file_descriptor)
    _validate_regular_stat(opened, path, kind="persistent file")
    try:
        current = os.lstat(path)
    except FileNotFoundError as exc:
        raise _unsafe_path_error(
            path,
            "persistent file",
            "path disappeared after open",
        ) from exc
    _validate_regular_stat(current, path, kind="persistent file")
    if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
        raise _unsafe_path_error(
            path,
            "persistent file",
            "opened file no longer matches its path",
        )
    return opened


def _open_existing_regular_handle(path: Path, *, writable: bool = False) -> BinaryIO:
    metadata = os.lstat(path)
    _validate_regular_stat(metadata, path, kind="persistent file")
    flags = os.O_RDWR if writable else os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOINHERIT", 0)
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        file_descriptor = os.open(path, flags)
    except OSError as exc:
        unsafe = _unsafe_open_failure(path, kind="persistent file", error=exc)
        if unsafe is not None:
            raise unsafe from exc
        raise
    try:
        _verify_regular_identity(path, file_descriptor)
        return os.fdopen(file_descriptor, "r+b" if writable else "rb")
    except BaseException:
        os.close(file_descriptor)
        raise


def _read_existing_regular_bytes(path: Path) -> bytes:
    with _open_existing_regular_handle(path) as handle:
        payload = handle.read()
        _verify_regular_identity(path, handle.fileno())
        return payload


def _read_up_to(handle: BinaryIO, limit: int, expected_size: int) -> bytes:
    """Return exactly what ``handle.read(limit)`` returns without reserving ``limit`` first.

    A buffered ``read(n)`` allocates ``n`` bytes before reading, so asking for a whole
    bound reserved it for every file, however small. The first read asks for the
    expected size plus the byte that shows where the file ends; only a file found longer
    than expected (it grew after its size was taken) is read further, to the same bound.
    """
    payload = handle.read(min(limit, max(expected_size, 0) + 1))
    if expected_size < len(payload) < limit:
        payload += handle.read(limit - len(payload))
    return payload


def _iter_existing_regular_bytes_bounded(
    path: Path, *, max_bytes: int,
) -> Generator[bytes, None, None]:
    """Read an existing regular file in bounded chunks; its identity is verified at the end.

    A consumer uses the content as a validated snapshot only after exhausting the iterator.
    """
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    with _open_existing_regular_handle(path) as handle:
        size = 0
        while chunk := handle.read(min(64 * 1024, max_bytes - size + 1)):
            size += len(chunk)
            if size > max_bytes:
                _verify_regular_identity(path, handle.fileno())
                raise AtomicReadLimitError(path, max_bytes=max_bytes)
            yield chunk
        _verify_regular_identity(path, handle.fileno())


def _read_existing_regular_bytes_bounded(path: Path, *, max_bytes: int) -> bytes:
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    with _open_existing_regular_handle(path) as handle:
        payload = _read_up_to(handle, max_bytes + 1, os.fstat(handle.fileno()).st_size)
        _verify_regular_identity(path, handle.fileno())
        if len(payload) > max_bytes:
            raise AtomicReadLimitError(path, max_bytes=max_bytes)
        return payload


def _touch_open_file(handle: BinaryIO) -> None:
    if os.name != "nt":
        os.utime(handle.fileno())
        return

    import ctypes
    import msvcrt
    from ctypes import wintypes

    files = _windows_files()
    now = files.file_time()
    files.current_time(ctypes.byref(now))
    os_handle = wintypes.HANDLE(cast("WindowsCRT", msvcrt).get_osfhandle(handle.fileno()))
    if not files.set_times(os_handle, None, ctypes.byref(now), ctypes.byref(now)):
        error = cast("WindowsCTypes", ctypes).get_last_error()
        raise OSError(error, cast("WindowsCTypes", ctypes).FormatError(error))


def _set_private_mode(file_descriptor: int, path: Path) -> None:
    fchmod = getattr(os, "fchmod", None)
    if fchmod is not None:
        fchmod(file_descriptor, 0o600)
        return
    if os.name != "nt":
        raise OSError(errno.ENOSYS, "file-descriptor chmod is unavailable")

    # CPython 3.10 on Windows has no os.fchmod. The mkstemp handle remains open,
    # which prevents rename-based swaps on Windows; verify identity around the
    # only supported pre-publication chmod fallback as an additional guard.
    _verify_regular_identity(path, file_descriptor)
    os.chmod(path, 0o600)
    _verify_regular_identity(path, file_descriptor)


def is_safe_regular_file(path: Path) -> bool:
    """Return whether *path* currently names one non-linked regular file."""
    try:
        safe_regular_file_stat(path)
    except OSError:
        return False
    return True


def safe_regular_file_stat(path: Path) -> os.stat_result:
    """Return lstat metadata for one safe regular file or raise the typed unsafe-path error."""
    metadata = os.lstat(path)
    _validate_regular_stat(metadata, path, kind="persistent file")
    return metadata


def ensure_safe_directory(path: Path) -> Path:
    """Create *path* if needed and return its verified, non-reparse resolved path."""
    try:
        path.mkdir(parents=True, exist_ok=True)
    except FileExistsError:
        # A dangling link or non-directory final entry is still inspectable by
        # lstat and should be reported as an explicit unsafe storage path.
        pass
    metadata = os.lstat(path)
    if stat.S_ISLNK(metadata.st_mode) or _is_reparse_point(metadata):
        raise _unsafe_path_error(
            path,
            "storage directory",
            "path is a symbolic link or junction",
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise _unsafe_path_error(path, "storage directory", "path is not a directory")
    return path.resolve(strict=True)


def _open_lock_with_fallback(
    path: Path, *, read_only_fallback: bool, existing_only: bool = False,
) -> BinaryIO:
    """Open a still-exclusively-locked local-cache sidecar, with no unlocked fallback."""
    try:
        return _open_lock_handle(path, writable=True, create=not existing_only)
    except OSError as exc:
        if not read_only_fallback or not _read_only_lock_fallback_allowed(exc):
            raise
    # Never create an unlocked read-only sidecar: it must have been provisioned
    # by an earlier cooperating writer and pass the same identity checks.
    return _open_lock_handle(path, writable=False, create=False)


@contextmanager
def _path_lock(
    path: Path, *, read_only_fallback: bool = False, existing_only: bool = False,
) -> Iterator[None]:
    """Serialize cooperating operations, optionally requiring pre-existing lock state."""
    lock_path = _lock_path(path)
    active_path = _PATH_LOCK_STATE.active_path
    if active_path is not None:
        raise AtomicLockReentryError(
            f"nested atomic path locks are not allowed: {active_path} -> {lock_path}"
        )
    _PATH_LOCK_STATE.active_path = lock_path
    try:
        if existing_only:
            lock_handle = _open_lock_with_fallback(
                lock_path, read_only_fallback=read_only_fallback, existing_only=True,
            )
        else:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                if not read_only_fallback or not _read_only_lock_fallback_allowed(exc):
                    raise
                lock_handle = _open_lock_handle(lock_path, writable=False, create=False)
            else:
                lock_handle = _open_lock_with_fallback(
                    lock_path,
                    read_only_fallback=read_only_fallback,
                )
        with lock_handle:
            _lock_file(lock_handle)
            try:
                _verify_lock_identity(lock_path, lock_handle.fileno())
                yield
            except BaseException:
                raise
            else:
                _verify_lock_identity(lock_path, lock_handle.fileno())
            finally:
                _unlock_file(lock_handle)
    finally:
        _PATH_LOCK_STATE.active_path = None


@contextmanager
def atomic_file_transaction(
    lock_path: Path,
    *,
    read_only_fallback: bool = False,
    include_parent_directory: bool = False,
    additional_directories: Iterable[Path] = (),
    existing_only: bool = False,
) -> Iterator[AtomicFileTransaction]:
    """Serialize bounded operations, optionally without provisioning parent/lock paths."""
    with _path_lock(
        lock_path, read_only_fallback=read_only_fallback, existing_only=existing_only,
    ):
        yield AtomicFileTransaction(
            lock_path,
            include_parent_directory=include_parent_directory,
            additional_directories=additional_directories,
        )


def _replace_with_writer(path: Path, writer: Callable[[BinaryIO], None]) -> None:
    """Prepare, sync and replace *path*; callers choose whether serialization is required."""
    _replace_file(path, writer, durable=True)


def _replace_file(path: Path, writer: Callable[[BinaryIO], None], *, durable: bool) -> None:
    tmp_name = ""
    temporary_stat: os.stat_result | None = None
    try:
        try:
            existing = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            _validate_regular_stat(existing, path, kind="persistent file")
        # The destination may already be close to a path/component length limit.
        # A unique sibling only needs the destination's directory, not its name.
        fd, tmp_name = tempfile.mkstemp(
            prefix=STAGING_FILE_PREFIX, suffix=STAGING_FILE_SUFFIX, dir=path.parent,
        )
        with os.fdopen(fd, "wb") as handle:
            writer(handle)
            handle.flush()
            _set_private_mode(handle.fileno(), Path(tmp_name))
            if durable:
                os.fsync(handle.fileno())
            temporary_stat = os.fstat(handle.fileno())
            _validate_regular_stat(temporary_stat, Path(tmp_name), kind="temporary file")
        try:
            existing = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            _validate_regular_stat(existing, path, kind="persistent file")
        if durable:
            _replace_path(tmp_name, path)
        else:
            os.replace(tmp_name, path)
        try:
            published = os.lstat(path)
            _validate_regular_stat(published, path, kind="persistent file")
            if temporary_stat is None or (
                temporary_stat.st_dev,
                temporary_stat.st_ino,
            ) != (published.st_dev, published.st_ino):
                raise _unsafe_path_error(
                    path,
                    "persistent file",
                    "published file does not match the prepared temporary file",
                )
            if durable:
                _fsync_parent_directory(path.parent)
        except Exception as exc:
            raise AtomicCommitError(path, operation="replace", cause=exc) from exc
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                Path(tmp_name).unlink(missing_ok=True)
            except OSError:
                pass


def _fsync_parent_directory(directory: Path) -> None:
    """Persist a directory entry after replace on POSIX when the filesystem supports it."""
    if os.name == "nt":
        return
    unsupported = {
        errno.EBADF,
        errno.EINVAL,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    }
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        directory_fd = os.open(directory, flags)
    except OSError as exc:
        if exc.errno in unsupported:
            return
        raise
    try:
        try:
            os.fsync(directory_fd)
        except OSError as exc:
            if exc.errno not in unsupported:
                raise
    finally:
        os.close(directory_fd)


def _write_payload_locked(path: Path, payload: bytes) -> None:
    def write(handle: BinaryIO) -> None:
        handle.write(payload)

    _replace_with_writer(path, write)


def _atomic_write(path: Path, writer: Callable[[BinaryIO], None]) -> None:
    with _path_lock(path):
        _replace_with_writer(path, writer)


def atomic_write_bytes(path: Path, payload: bytes) -> None:
    """Serialize writers and atomically replace *path* with binary payload."""

    def write(handle: BinaryIO) -> None:
        handle.write(payload)

    _atomic_write(path, write)


def atomic_write_text(path: Path, payload: str) -> None:
    """Serialize writers and atomically replace *path* with UTF-8 text."""
    atomic_write_bytes(path, payload.encode("utf-8"))


def atomic_publish_bytes(path: Path, payload: bytes) -> None:
    """Publish one complete output without a persistent lock sidecar.

    Concurrent publishers are whole-file, last-completed-writer wins. This is intended for
    one-shot user outputs, not shared mutable storage that requires cross-process serialization.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_payload_locked(path, payload)


def atomic_publish_copy(path: Path, payload: bytes) -> None:
    """Publish a copy of data that is stored durably elsewhere: whole or not at all, not synced.

    Readers see the whole old or the whole new file, but a power failure may lose it.
    """

    def write(handle: BinaryIO) -> None:
        handle.write(payload)

    _replace_file(path, write, durable=False)


def atomic_publish_text(path: Path, payload: str) -> None:
    """Publish one UTF-8 output atomically without a persistent lock sidecar."""
    atomic_publish_bytes(path, payload.encode("utf-8"))


def atomic_publish_text_chunks(
    path: Path,
    chunks: Iterable[str],
    *,
    on_prepared: Callable[[], None] | None = None,
) -> None:
    """Publish an incremental UTF-8 output using the existing atomic boundary.

    Only a bounded encoding/write buffer is owned here. A producer may still
    own its input or a large text chunk. Failed iteration/encoding never replaces
    the previous output. The optional callback separates preparation from the
    existing flush, replace and post-commit verification operations.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    def write(handle: BinaryIO) -> None:
        buffer = bytearray()
        for chunk in chunks:
            if type(chunk) is not str:
                raise TypeError("output chunks must be strings")
            for offset in range(0, len(chunk), 4096):
                part = chunk[offset:offset + 4096].encode("utf-8")
                if len(buffer) + len(part) > 64 * 1024:
                    handle.write(buffer)
                    buffer.clear()
                buffer.extend(part)
        if buffer:
            handle.write(buffer)
        if on_prepared is not None:
            on_prepared()

    _replace_with_writer(path, write)


def atomic_read_bytes(path: Path, *, existing_only: bool = False) -> bytes:
    """Read *path* without racing a cooperating Windows replacement."""
    with _path_lock(path, read_only_fallback=True, existing_only=existing_only):
        return _read_existing_regular_bytes(path)


def atomic_read_bytes_bounded(
    path: Path, *, max_bytes: int, existing_only: bool = False,
) -> bytes:
    """Read at most ``max_bytes + 1`` bytes under the path lock and fail if oversized."""
    with _path_lock(path, read_only_fallback=True, existing_only=existing_only):
        return _read_existing_regular_bytes_bounded(path, max_bytes=max_bytes)


def atomic_read_text(path: Path, *, existing_only: bool = False) -> str:
    """Read a UTF-8 file without racing a cooperating replacement."""
    return atomic_read_bytes(path, existing_only=existing_only).decode("utf-8")


def atomic_update_bytes(
    path: Path,
    update: Callable[[bytes], bytes | None],
) -> bytes:
    """Atomically read and optionally replace *path* under one exclusive lock.

    The callback runs while the cross-process lock is held. Returning ``None``
    preserves the current bytes; otherwise the replacement is fsynced and
    atomically installed. The resulting snapshot is returned in either case.
    """
    with _path_lock(path, read_only_fallback=True):
        current = _read_existing_regular_bytes(path)
        replacement = update(current)
        if replacement is None:
            return current
        _write_payload_locked(path, replacement)
        return replacement


def _create_or_validate_locked(
    path: Path,
    payload: bytes,
    validate_existing: Callable[[bytes], None],
    *,
    refresh_existing: bool,
) -> bool:
    try:
        existing_handle = _open_existing_regular_handle(path, writable=refresh_existing)
    except FileNotFoundError:
        _write_payload_locked(path, payload)
        return True
    with existing_handle:
        current = existing_handle.read()
        _verify_regular_identity(path, existing_handle.fileno())
        validate_existing(current)
        if refresh_existing:
            _touch_open_file(existing_handle)
            _verify_regular_identity(path, existing_handle.fileno())
        return False


def atomic_create_or_validate_bytes(
    path: Path,
    payload: bytes,
    validate_existing: Callable[[bytes], None],
) -> bool:
    """Create a complete file or validate the existing snapshot under one path lock."""
    with _path_lock(path):
        return _create_or_validate_locked(
            path,
            payload,
            validate_existing,
            refresh_existing=False,
        )


def atomic_create_or_refresh_bytes(
    path: Path,
    payload: bytes,
    validate_existing: Callable[[bytes], None],
) -> bool:
    """Create *path* or validate and refresh its existing contents atomically."""
    with _path_lock(path):
        return _create_or_validate_locked(
            path,
            payload,
            validate_existing,
            refresh_existing=True,
        )


def _raise_if_repair_cancelled(
    cancellation_requested: threading.Event | None,
) -> None:
    if cancellation_requested is not None and cancellation_requested.is_set():
        raise AtomicRepairCancelledError(
            "content-addressed artifact repair cancelled before mutation"
        )


def _create_or_refresh_repair_locked(
    path: Path,
    payload: bytes,
    validate_existing: Callable[[bytes], None],
    *,
    cancellation_requested: threading.Event | None = None,
) -> bool:
    """Create, refresh, or explicitly repair one exact-size content-addressed file.

    An existing file is replaced only when it exceeds the authoritative replacement
    envelope size or when ``validate_existing`` raises
    :class:`AtomicRepairValidationError`. Every other exception preserves the file.
    The return value is true only when the path was missing.
    """

    _raise_if_repair_cancelled(cancellation_requested)
    try:
        existing_handle = _open_existing_regular_handle(path, writable=True)
    except FileNotFoundError:
        _raise_if_repair_cancelled(cancellation_requested)
        _write_payload_locked(path, payload)
        return True

    repair = False
    with existing_handle:
        current = existing_handle.read(len(payload) + 1)
        _verify_regular_identity(path, existing_handle.fileno())
        if len(current) > len(payload):
            repair = True
        else:
            try:
                validate_existing(current)
            except AtomicRepairValidationError:
                repair = True
            else:
                _raise_if_repair_cancelled(cancellation_requested)
                _touch_open_file(existing_handle)
                _verify_regular_identity(path, existing_handle.fileno())
                return False

    if repair:
        _raise_if_repair_cancelled(cancellation_requested)
        _write_payload_locked(path, payload)
    return False


def atomic_create_or_refresh_repair_bytes(
    path: Path,
    payload: bytes,
    validate_existing: Callable[[bytes], None],
    *,
    cancellation_requested: threading.Event | None = None,
) -> bool:
    """Create, refresh, or explicitly repair one exact-size content-addressed file."""
    _raise_if_repair_cancelled(cancellation_requested)
    with _path_lock(path):
        return _create_or_refresh_repair_locked(
            path,
            payload,
            validate_existing,
            cancellation_requested=cancellation_requested,
        )


def _unlink_if_locked(path: Path, predicate: Callable[[os.stat_result], bool]) -> bool:
    try:
        handle = _open_existing_regular_handle(path)
    except FileNotFoundError:
        return False
    with handle:
        current_stat = _verify_regular_identity(path, handle.fileno())
        if not predicate(current_stat):
            return False
        _verify_regular_identity(path, handle.fileno())
    # Windows cannot unlink a CRT-open file. Revalidate immediately after close;
    # a hostile writer with parent-directory access remains outside the cooperative contract.
    try:
        current_path_stat = os.lstat(path)
    except FileNotFoundError:
        return False
    _validate_regular_stat(current_path_stat, path, kind="persistent file")
    if (current_stat.st_dev, current_stat.st_ino) != (
        current_path_stat.st_dev,
        current_path_stat.st_ino,
    ):
        raise _unsafe_path_error(
            path,
            "persistent file",
            "file changed before unlink",
        )
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    try:
        _fsync_parent_directory(path.parent)
    except Exception as exc:
        raise AtomicCommitError(path, operation="unlink", cause=exc) from exc
    return True


def atomic_unlink_if(path: Path, predicate: Callable[[os.stat_result], bool]) -> bool:
    """Delete *path* only when its locked, current stat satisfies *predicate*."""
    with _path_lock(path):
        return _unlink_if_locked(path, predicate)


def load_or_create_key(
    path: Path,
    *,
    length: int = 32,
    before_create: Callable[[], None] | None = None,
    transaction: AtomicFileTransaction | None = None,
) -> bytes:
    """Load or create a fixed-size key under the same cross-process lock discipline."""

    def load_or_create(locked: AtomicFileTransaction) -> bytes:
        try:
            key = locked.read_bytes(path, max_bytes=length)
        except FileNotFoundError:
            if before_create is not None:
                before_create()
            key = os.urandom(length)
            locked.write_bytes(path, key)
            return key
        if len(key) != length:
            raise ValueError("invalid encryption key length")
        return key

    if transaction is not None:
        transaction._validate_lock_target(path)
        return load_or_create(transaction)
    with atomic_file_transaction(path, read_only_fallback=True) as locked:
        return load_or_create(locked)
