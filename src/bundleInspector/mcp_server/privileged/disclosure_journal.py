"""Durable, exclusively owned persistence for the source-disclosure byte ledger.

The committed unique-byte charge that enforces VAL-037 must survive restarts without allowing two live
processes to read the same snapshot and commit divergent budgets. Each journal therefore combines:

* an AES-GCM-authenticated atomic snapshot;
* one nonblocking, process-lifetime exclusive lease on a dedicated sibling file; and
* an acquisition-PID check plus fork-child revocation on every durable-state access.

POSIX uses ``flock`` and Windows uses ``msvcrt.locking``. Explicit ``close`` or context exit releases the
lease, and OS process termination releases it after a crash. A fork child closes only its inherited file
descriptor without issuing ``LOCK_UN``, so it cannot release the parent's shared lock or use the copied
in-memory ledger. WSL paths backed by ``9p``/``drvfs`` and Windows remote paths are rejected because the
two lock APIs do not interoperate there. Snapshot rollback by an attacker who controls the protected
filesystem remains outside this boundary and requires an external monotonic anchor.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import weakref
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, BinaryIO, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.storage.atomic import (
    atomic_read_bytes,
    atomic_write_bytes,
    ensure_safe_directory,
)

if TYPE_CHECKING:
    from bundleInspector.core.windows_platform_types import WindowsCRT, WindowsCTypes

__all__ = [
    "DisclosureJournal",
    "DisclosureJournalLeaseError",
    "JournalTamperError",
    "LedgerState",
]

_Key = tuple[str, str]
_Interval = tuple[int, int]

_MAGIC = b"BIDL1"  # BundleInspector Disclosure Ledger v1
_NONCE_BYTES = 12
_SCHEMA = 1
_LEASE_SUFFIX = ".lease"
_LEASE_ACTIVE_MESSAGE = "source-disclosure state is already active"
_LEASE_UNAVAILABLE_MESSAGE = "source-disclosure state lease is unavailable"
_LEASE_CLOSED_MESSAGE = "source-disclosure state lease is closed"
_MAX_MOUNTINFO_BYTES = 1 << 20
_WSL_SHARED_FILESYSTEMS = frozenset({"9p", "drvfs"})
_WINDOWS_DRIVE_UNKNOWN = 0
_WINDOWS_DRIVE_NO_ROOT_DIR = 1
_WINDOWS_DRIVE_REMOTE = 4
_MOUNTINFO_ESCAPE = re.compile(rb"\\([0-7]{3})")


class DisclosureJournalLeaseError(RuntimeError):
    """The process-lifetime exclusive lease could not be acquired or is no longer active."""

    def __init__(self, message: str, *, contended: bool = False) -> None:
        super().__init__(message)
        self.contended = contended


class JournalTamperError(ValueError):
    """The persisted disclosure ledger is missing its seal, corrupt, or tampered with (fail-closed)."""


@dataclass(frozen=True)
class LedgerState:
    """The committed intervals and per-key asset sizes restored from (or written to) the journal."""

    committed: dict[_Key, list[_Interval]] = field(default_factory=dict)
    totals: dict[_Key, int] = field(default_factory=dict)


class DisclosureJournal:
    """Sealed, crash-safe, restart-surviving snapshot of one principal's committed disclosure charge."""

    def __init__(self, *, path: Path, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("disclosure-ledger key must be at least 32 bytes")
        self._aead = AESGCM(key[:32])
        self._lease_handle: BinaryIO | None = None
        self._lease_owner_pid: int | None = None
        self._closed_explicitly = False
        try:
            parent = ensure_safe_directory(path.parent)
            if not path.name:
                raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE)
            if _lease_filesystem_is_unsupported(parent):
                raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE)
            self._path = parent / path.name
            self._lease_path = self._path.with_name(f"{self._path.name}{_LEASE_SUFFIX}")
            self._lease_handle = _open_and_lock_lease(self._lease_path)
            self._lease_owner_pid = os.getpid()
            _ACTIVE_JOURNALS.add(self)
        except DisclosureJournalLeaseError:
            raise
        except OSError:
            raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE) from None

    # -- process-lifetime lease ----------------------------------------------------------------

    def __enter__(self) -> DisclosureJournal:
        self._require_lease()
        return self

    def __exit__(
        self,
        _exc_type: object,
        _exc_value: object,
        _traceback: object,
    ) -> None:
        self.close()

    def close(self) -> None:
        """Idempotently release this process' exclusive ownership of the durable ledger."""
        handle = self._lease_handle
        if handle is None:
            return
        owner_pid = self._lease_owner_pid
        self._lease_handle = None
        self._lease_owner_pid = None
        _ACTIVE_JOURNALS.discard(self)
        if owner_pid == os.getpid():
            self._closed_explicitly = True
            try:
                _unlock_lease(handle)
            except OSError:
                # Closing the descriptor is the authoritative OS-level release path.
                pass
        handle.close()

    def __del__(self) -> None:
        """Best-effort fallback; callers should use ``close`` or a context manager."""
        try:
            self.close()
        except BaseException:
            pass

    def assert_active(self) -> None:
        """Fail closed unless this exact process still owns the exclusive durable-state lease."""
        self._require_lease()

    def _require_lease(self) -> BinaryIO:
        if self._closed_explicitly:
            raise DisclosureJournalLeaseError(_LEASE_CLOSED_MESSAGE)
        if self._lease_owner_pid != os.getpid():
            raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE)
        handle = self._lease_handle
        if handle is None or handle.closed:
            raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE)
        try:
            _verify_lease_identity(self._lease_path, handle.fileno())
        except OSError:
            raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE) from None
        return handle

    def _revoke_inherited_lease(self) -> None:
        """Drop a fork-inherited descriptor without unlocking the parent's shared lock."""
        handle = self._lease_handle
        self._lease_handle = None
        self._lease_owner_pid = None
        self._closed_explicitly = False
        _ACTIVE_JOURNALS.discard(self)
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    # -- load / persist ------------------------------------------------------------------------

    def load(self) -> LedgerState:
        """Restore the committed charge; empty on a missing file, ``JournalTamperError`` on tamper."""
        self._require_lease()
        try:
            sealed = atomic_read_bytes(self._path)
        except FileNotFoundError:
            return LedgerState()
        return _decode(self._open(sealed))

    def persist(self, committed: dict[_Key, list[_Interval]], totals: dict[_Key, int]) -> None:
        """Durably write the full committed state; raises on any I/O or sealing failure (fail-closed)."""
        self._require_lease()
        atomic_write_bytes(self._path, self._seal(_encode(committed, totals)))

    # -- sealing -------------------------------------------------------------------------------

    def _seal(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return _MAGIC + nonce + self._aead.encrypt(nonce, plaintext, _MAGIC)

    def _open(self, sealed: bytes) -> bytes:
        if len(sealed) < len(_MAGIC) + _NONCE_BYTES + 16 or not sealed.startswith(_MAGIC):
            raise JournalTamperError("disclosure ledger is missing its seal")
        nonce = sealed[len(_MAGIC) : len(_MAGIC) + _NONCE_BYTES]
        ciphertext = sealed[len(_MAGIC) + _NONCE_BYTES :]
        try:
            return self._aead.decrypt(nonce, ciphertext, _MAGIC)
        except InvalidTag as exc:
            raise JournalTamperError("disclosure ledger failed authentication") from exc


def _open_and_lock_lease(path: Path) -> BinaryIO:
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        pass
    else:
        _validate_lease_stat(existing)

    flags = os.O_RDWR | os.O_CREAT
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOINHERIT", 0)
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        file_descriptor = os.open(path, flags, 0o600)
    except OSError:
        raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE) from None

    try:
        _verify_lease_identity(path, file_descriptor)
        handle = os.fdopen(file_descriptor, "r+b", buffering=0)
    except BaseException:
        os.close(file_descriptor)
        raise

    locked = False
    try:
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
            os.fsync(handle.fileno())
        handle.seek(0)
        try:
            _lock_lease_nonblocking(handle)
        except OSError as exc:
            if _is_lock_contention(exc):
                raise DisclosureJournalLeaseError(
                    _LEASE_ACTIVE_MESSAGE,
                    contended=True,
                ) from None
            raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE) from None
        locked = True
        _verify_lease_identity(path, handle.fileno())
        return handle
    except BaseException:
        if locked:
            try:
                _unlock_lease(handle)
            except OSError:
                pass
        handle.close()
        raise


def _lease_filesystem_is_unsupported(path: Path) -> bool:
    if os.name == "nt":
        return _windows_path_is_remote_or_unknown(path)
    if not _is_wsl_kernel():
        return False
    return _wsl_path_is_unsupported(path)


def _wsl_path_is_unsupported(path: Path | PurePosixPath) -> bool:
    filesystem_type = _mount_filesystem_type(path)
    return (
        filesystem_type is None
        or filesystem_type.casefold() in _WSL_SHARED_FILESYSTEMS
    )


def _windows_path_is_remote_or_unknown(path: Path) -> bool:
    import ctypes
    from ctypes import wintypes

    anchor = path.anchor
    if not anchor:
        return True
    get_drive_type = cast("WindowsCTypes", ctypes).WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    get_drive_type.argtypes = [wintypes.LPCWSTR]
    get_drive_type.restype = wintypes.UINT
    drive_type = int(get_drive_type(anchor))
    return drive_type in {
        _WINDOWS_DRIVE_UNKNOWN,
        _WINDOWS_DRIVE_NO_ROOT_DIR,
        _WINDOWS_DRIVE_REMOTE,
    }


def _is_wsl_kernel() -> bool:
    if os.name == "nt" or not hasattr(os, "uname"):
        return False
    return "microsoft" in os.uname().release.casefold()


def _read_mountinfo_bytes() -> bytes | None:
    try:
        with open("/proc/self/mountinfo", "rb") as handle:
            payload = handle.read(_MAX_MOUNTINFO_BYTES + 1)
    except OSError:
        return None
    if len(payload) > _MAX_MOUNTINFO_BYTES:
        return None
    return payload


def _mount_filesystem_type(path: Path | PurePosixPath) -> str | None:
    payload = _read_mountinfo_bytes()
    if payload is None:
        return None
    target = PurePosixPath(os.fspath(path))
    candidates: list[tuple[int, PurePosixPath, str]] = []
    for line in payload.splitlines():
        parsed = _parse_mountinfo_line(line)
        if parsed is None:
            continue
        mount_point, filesystem_type = parsed
        try:
            relative = target == mount_point or target.is_relative_to(mount_point)
        except (OSError, ValueError):
            continue
        if relative:
            candidates.append((len(mount_point.parts), mount_point, filesystem_type))
    if not candidates:
        return None
    longest = max(candidate[0] for candidate in candidates)
    matches = {
        (mount_point, filesystem_type)
        for depth, mount_point, filesystem_type in candidates
        if depth == longest
    }
    if len(matches) != 1:
        return None
    return next(iter(matches))[1]


def _parse_mountinfo_line(line: bytes) -> tuple[PurePosixPath, str] | None:
    sections = line.split(b" - ")
    if len(sections) != 2:
        return None
    mount_fields = sections[0].split()
    filesystem_fields = sections[1].split()
    if len(mount_fields) < 5 or len(filesystem_fields) < 2:
        return None
    try:
        mount_point = PurePosixPath(
            os.fsdecode(_decode_mountinfo_field(mount_fields[4]))
        )
        filesystem_type = filesystem_fields[0].decode("ascii", "strict")
    except (UnicodeError, ValueError):
        return None
    if not mount_point.is_absolute() or not filesystem_type:
        return None
    return mount_point, filesystem_type


def _decode_mountinfo_field(value: bytes) -> bytes:
    return _MOUNTINFO_ESCAPE.sub(
        lambda match: bytes((int(match.group(1), 8),)),
        value,
    )


def _validate_lease_stat(metadata: os.stat_result) -> None:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or bool(getattr(metadata, "st_file_attributes", 0) & reparse_flag)
        or metadata.st_nlink != 1
    ):
        raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE)


def _verify_lease_identity(path: Path, file_descriptor: int) -> None:
    opened = os.fstat(file_descriptor)
    _validate_lease_stat(opened)
    try:
        current = os.lstat(path)
    except OSError:
        raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE) from None
    _validate_lease_stat(current)
    if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
        raise DisclosureJournalLeaseError(_LEASE_UNAVAILABLE_MESSAGE)


def _lock_lease_nonblocking(handle: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        handle.seek(0)
        native_crt = cast("WindowsCRT", msvcrt)
        native_crt.locking(handle.fileno(), native_crt.LK_NBLCK, 1)
        return

    fcntl = import_module("fcntl")
    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_lease(handle: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        handle.seek(0)
        native_crt = cast("WindowsCRT", msvcrt)
        native_crt.locking(handle.fileno(), native_crt.LK_UNLCK, 1)
        return

    fcntl = import_module("fcntl")
    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _is_lock_contention(error: OSError) -> bool:
    return error.errno in {
        errno.EACCES,
        errno.EAGAIN,
        errno.EDEADLK,
    } or getattr(error, "winerror", None) in {32, 33, 36, 158}


_ACTIVE_JOURNALS: weakref.WeakSet[DisclosureJournal] = weakref.WeakSet()


def _revoke_fork_inherited_journals() -> None:
    for journal in tuple(_ACTIVE_JOURNALS):
        journal._revoke_inherited_lease()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_revoke_fork_inherited_journals)


def _encode(committed: dict[_Key, list[_Interval]], totals: dict[_Key, int]) -> bytes:
    payload = {
        "schema": _SCHEMA,
        "committed": sorted(
            [principal, family, int(start), int(end)]
            for (principal, family), intervals in committed.items()
            for start, end in intervals
            if end > start
        ),
        "totals": sorted(
            [principal, family, int(total)] for (principal, family), total in totals.items()
        ),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode(plaintext: bytes) -> LedgerState:
    try:
        payload = json.loads(plaintext)
    except (UnicodeDecodeError, ValueError) as exc:
        raise JournalTamperError("disclosure ledger payload is not valid JSON") from exc
    if not isinstance(payload, dict) or payload.get("schema") != _SCHEMA:
        raise JournalTamperError("disclosure ledger schema is unrecognized")
    committed: dict[_Key, list[_Interval]] = {}
    for record in payload.get("committed", []):
        principal, family, start, end = _record4(record)
        committed.setdefault((principal, family), []).append((start, end))
    totals: dict[_Key, int] = {}
    for record in payload.get("totals", []):
        principal, family, total = _record3(record)
        totals[(principal, family)] = total
    return LedgerState(committed=committed, totals=totals)


def _record4(record: object) -> tuple[str, str, int, int]:
    if not isinstance(record, list) or len(record) != 4:
        raise JournalTamperError("disclosure ledger committed record is malformed")
    principal, family, start, end = record
    if (
        not isinstance(principal, str)
        or not isinstance(family, str)
        or not _is_int(start)
        or not _is_int(end)
        or not 0 <= start < end
    ):
        raise JournalTamperError("disclosure ledger committed record is malformed")
    return principal, family, start, end


def _record3(record: object) -> tuple[str, str, int]:
    if not isinstance(record, list) or len(record) != 3:
        raise JournalTamperError("disclosure ledger totals record is malformed")
    principal, family, total = record
    if not isinstance(principal, str) or not isinstance(family, str) or not _is_int(total) or total < 0:
        raise JournalTamperError("disclosure ledger totals record is malformed")
    return principal, family, total


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)
