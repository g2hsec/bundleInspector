"""Where report spools live: inside the configured private work area (S-5).

Report rendering spools findings to disk: the journal command spool and the dashboard fragment
spool (both encrypted with a key that exists only in memory), and the package SARIF / HTML
indexes (SQLite). They used to live under the OS temporary directory, outside the configured
cache, where a killed process left them behind. A CLI command now configures the private work
area of its job (``temp_dir`` when set, else ``cache_dir``) and every spool is created inside
``<area>/.report-spools/owner-<pid>-<token>/``:

* the owner directory holds an exclusive lock on its ``.lock`` file for the process lifetime and
  is removed when the process exits normally;
* at configuration, owner directories whose lock can be taken (their process is gone) are
  removed, together with the spools a killed process left in them. A live owner's lock cannot be
  taken, so concurrent commands sharing a work area never remove each other's spools.

Without configuration (library use) spools keep using the OS temporary directory.
"""

from __future__ import annotations

import atexit
import os
import secrets
import stat
import tempfile
import threading
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

import structlog

from bundleInspector.storage.atomic import _lock_file, _unlock_file, ensure_safe_directory

logger = structlog.get_logger(__name__)

SPOOL_ROOT_NAME = ".report-spools"
_OWNER_PREFIX = "owner-"
_LOCK_NAME = ".lock"
# Orphan removal walks only what spools create (a few levels, bounded entry count).
_MAX_ORPHAN_DEPTH = 4
_MAX_ORPHAN_ENTRIES = 100_000
_REPARSE_POINT = 0x400

_state_lock = threading.Lock()
_owner: tuple[Path, Path, BinaryIO] | None = None  # (work area root, owner directory, held lock)


def configure(work_area: Path) -> Path:
    """Create this process's owner directory under ``work_area`` and remove orphaned spools.

    Idempotent for the same work area; configuring another area releases the previous one.
    Returns the owner directory spools are created in.
    """
    global _owner
    root = ensure_safe_directory(Path(work_area) / SPOOL_ROOT_NAME)
    with _state_lock:
        if _owner is not None and _owner[0] == root and _owner[1].is_dir():
            return _owner[1]
        _release_locked()
        removed = remove_orphans(root)
        owner = root / f"{_OWNER_PREFIX}{os.getpid()}-{secrets.token_hex(8)}"
        owner.mkdir(mode=0o700)
        try:
            # Held (locked) for the process lifetime; `_release_locked` closes it.
            handle = open(owner / _LOCK_NAME, "a+b")
        except BaseException:
            with suppress(OSError):
                owner.rmdir()
            raise
        try:
            _lock_file(handle, blocking=False)
        except BaseException:
            handle.close()
            with suppress(OSError):
                (owner / _LOCK_NAME).unlink()
                owner.rmdir()
            raise
        _owner = (root, owner, handle)
    if removed:
        logger.info("report_spool_orphans_removed", count=removed)
    return owner


def spool_parent() -> Path:
    """The directory under which a report spool creates its private temporary directory."""
    current = _owner
    if current is not None:
        return current[1]
    return Path(tempfile.gettempdir()).resolve(strict=True)


def release() -> None:
    """Unlock and remove this process's owner directory (registered to run at exit)."""
    with _state_lock:
        _release_locked()


def _release_locked() -> None:
    global _owner
    current, _owner = _owner, None
    if current is None:
        return
    _root, owner, handle = current
    with suppress(OSError):
        _unlock_file(handle)
    handle.close()
    try:
        (owner / _LOCK_NAME).unlink()
        owner.rmdir()
    except OSError:
        # A spool that is still open (or was leaked) keeps the directory; it is an orphan for the
        # next command that configures this work area.
        logger.warning("report_spool_owner_retained", owner=owner.name)


def remove_orphans(root: Path) -> int:
    """Remove owner directories under ``root`` whose lock can be taken; return how many."""
    removed = 0
    try:
        entries = sorted(os.scandir(root), key=lambda entry: entry.name)
    except OSError:
        return 0
    for entry in entries:
        if not entry.name.startswith(_OWNER_PREFIX) or not _plain_directory(entry):
            continue
        lock_path = Path(entry.path) / _LOCK_NAME
        try:
            handle = open(lock_path, "a+b")
        except OSError:
            continue
        try:
            try:
                _lock_file(handle, blocking=False)
            except OSError:
                continue  # a live process owns it
            with suppress(OSError):
                _unlock_file(handle)
        finally:
            handle.close()
        if _remove_owner_tree(Path(entry.path)):
            removed += 1
    return removed


def _plain_directory(entry: os.DirEntry[str]) -> bool:
    try:
        metadata = entry.stat(follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(metadata.st_mode) and not getattr(metadata, "st_file_attributes", 0) & _REPARSE_POINT


def _remove_owner_tree(owner: Path) -> bool:
    """Remove an orphaned owner directory; any link or reparse point leaves it untouched."""
    files: list[Path] = []
    directories: list[Path] = []
    pending: list[tuple[Path, int]] = [(owner, 0)]
    while pending:
        directory, depth = pending.pop()
        directories.append(directory)
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return False
        for entry in entries:
            if len(files) + len(directories) > _MAX_ORPHAN_ENTRIES:
                return False
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError:
                return False
            if getattr(metadata, "st_file_attributes", 0) & _REPARSE_POINT or stat.S_ISLNK(metadata.st_mode):
                logger.warning("report_spool_orphan_link_retained", owner=owner.name)
                return False
            if stat.S_ISDIR(metadata.st_mode):
                if depth + 1 > _MAX_ORPHAN_DEPTH:
                    return False
                pending.append((Path(entry.path), depth + 1))
            elif stat.S_ISREG(metadata.st_mode):
                files.append(Path(entry.path))
            else:
                return False
    try:
        for path in files:
            path.unlink()
        for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
            directory.rmdir()
    except OSError:
        logger.warning("report_spool_orphan_retained", owner=owner.name)
        return False
    return True


atexit.register(release)
